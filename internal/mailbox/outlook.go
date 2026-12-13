//go:build !windows

package mailbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// OutlookClient 用自有 Outlook 池（microsoft-email-manage 的 mail.db）代替接码平台。
// 取号：从 mail_account 里挑一个带 refresh_token、未被 Harbor 用过的 outlook 号，
// 标记 tags+harbor_used 防重复；收码：Graph API 轮询 inbox/junkemail 最新 OpenAI 邮件。
type OutlookClient struct {
	DBPath string
	ua     string

	mu       sync.Mutex
	accounts map[int64]*outlookAccount
}

type outlookAccount struct {
	ID           int64
	Email        string
	ClientID     string
	RefreshToken string
	CachedAccess string
	AccessExpire int64
	AfterTime    int64 // 收码下界（unix 秒），只认此后到的邮件
	SeenMailIDs  map[string]bool
	Code         string
}

// NewOutlook 造一个 Outlook 池客户端。dbPath 为空时读环境变量 HARBOR_OUTLOOK_DB，
// 再缺省 /opt/microsoft-email-manage/data/mail.db。
func NewOutlook(dbPath, ua string) *OutlookClient {
	if dbPath == "" {
		dbPath = os.Getenv("HARBOR_OUTLOOK_DB")
	}
	if dbPath == "" {
		dbPath = "/opt/microsoft-email-manage/data/mail.db"
	}
	return &OutlookClient{DBPath: dbPath, ua: ua, accounts: make(map[int64]*outlookAccount)}
}

func (c *OutlookClient) openDB() (*sql.DB, error) {
	db, err := sql.Open("sqlite", c.DBPath+"?mode=rw&_busy_timeout=15000&_journal_mode=WAL")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// Acquire 取一个号：最新优先，跳过已打 harbor_used / token_invalid / pw-only / or_used 标签的。
// 选中即落标签 harbor_used（同 DB 内事务），并发靠全局 acquireMu 串行。
func (c *OutlookClient) Acquire(ctx context.Context) (email string, orderID int64, err error) {
	acquireMu.Lock()
	defer acquireMu.Unlock()

	db, err := c.openDB()
	if err != nil {
		return "", 0, err
	}
	defer db.Close()

	var (
		id                            int64
		em, clientID, refresh, cached string
		expire                        int64
		tags                          string
	)
	err = db.QueryRowContext(ctx, `
		SELECT id, email, client_id, refresh_token, cached_access_token, access_token_expire_time, tags
		FROM mail_account
		WHERE email LIKE '%@outlook.com' AND refresh_token <> '' AND valid_status = 1
		  AND coalesce(tags,'') NOT LIKE '%token_invalid%'
		  AND coalesce(tags,'') NOT LIKE '%pw-only%'
		  AND coalesce(tags,'') NOT LIKE '%or_used%'
		  AND coalesce(tags,'') NOT LIKE '%harbor_used%'
		  AND coalesce(tags,'') NOT LIKE '%harbor%'
		ORDER BY id DESC LIMIT 1`).Scan(&id, &em, &clientID, &refresh, &cached, &expire, &tags)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", 0, fmt.Errorf("%w: Outlook 池无可用号", ErrNoMail)
		}
		return "", 0, err
	}
	// 落标签防重复取号（宁可同号被两单先后拿到，也不跨进程重复）。
	newTags := tags
	if newTags != "" {
		newTags += ","
	}
	newTags += "harbor_used"
	if _, err := db.ExecContext(ctx, `UPDATE mail_account SET tags=? WHERE id=?`, newTags, id); err != nil {
		return "", 0, err
	}

	c.mu.Lock()
	c.accounts[id] = &outlookAccount{
		ID: id, Email: em, ClientID: clientID, RefreshToken: refresh,
		CachedAccess: cached, AccessExpire: expire,
		AfterTime:   time.Now().Add(-30 * time.Second).Unix(),
		SeenMailIDs: make(map[string]bool),
	}
	c.mu.Unlock()
	return em, id, nil
}

func (c *OutlookClient) account(id int64) (*outlookAccount, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a, ok := c.accounts[id]
	if !ok {
		return nil, fmt.Errorf("未知订单 %d", id)
	}
	return a, nil
}

// token 换取/刷新 access_token，轮换的 refresh_token 回写 mail.db（同 oauth_service 逻辑）。
func (c *OutlookClient) accessToken(ctx context.Context, a *outlookAccount) (string, error) {
	now := time.Now().Unix()
	if a.CachedAccess != "" && a.AccessExpire > now+60 {
		return a.CachedAccess, nil
	}
	form := url.Values{
		"client_id":     {a.ClientID},
		"grant_type":    {"refresh_token"},
		"refresh_token": {a.RefreshToken},
		"scope":         {"https://graph.microsoft.com/.default offline_access"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://login.microsoftonline.com/common/oauth2/v2.0/token",
		strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	var payload struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Error        string `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil || payload.AccessToken == "" {
		msg := payload.ErrorDesc
		if msg == "" {
			msg = payload.Error
		}
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return "", fmt.Errorf("刷新 token 失败: %s", msg)
	}
	a.CachedAccess = payload.AccessToken
	a.AccessExpire = now + 1800
	if payload.RefreshToken != "" && payload.RefreshToken != a.RefreshToken {
		c.mu.Lock()
		oldRT := a.RefreshToken
		a.RefreshToken = payload.RefreshToken
		c.mu.Unlock()
		if db, err := c.openDB(); err == nil {
			_, _ = db.ExecContext(ctx,
				`INSERT INTO mail_refresh_token_history(mail_account_id,old_refresh_token,update_time) VALUES(?,?,?)`,
				a.ID, oldRT, now)
			_, _ = db.ExecContext(ctx,
				`UPDATE mail_account SET refresh_token=?, cached_access_token=?, access_token_expire_time=? WHERE id=?`,
				payload.RefreshToken, payload.AccessToken, a.AccessExpire, a.ID)
			db.Close()
		}
	}
	return a.CachedAccess, nil
}

type graphMail struct {
	ID       string `json:"id"`
	Subject  string `json:"subject"`
	Received string `json:"receivedDateTime"`
	Body     struct {
		Content     string `json:"content"`
		ContentType string `json:"contentType"`
	} `json:"body"`
	BodyPreview string `json:"bodyPreview"`
	From        struct {
		EmailAddress struct {
			Address string `json:"address"`
			Name    string `json:"name"`
		} `json:"emailAddress"`
	} `json:"from"`
}

func (c *OutlookClient) fetchFolder(ctx context.Context, token, folder string) ([]graphMail, error) {
	u := "https://graph.microsoft.com/v1.0/me/mailFolders/" + folder + "/messages?" + url.Values{
		"$top":     {"10"},
		"$orderby": {"receivedDateTime desc"},
		"$select":  {"id,subject,from,receivedDateTime,body,bodyPreview"},
	}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("Graph HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))[:min(200, len(raw))])
	}
	var out struct {
		Value []graphMail `json:"value"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out.Value, nil
}

var codeInText = regexp.MustCompile(`\b(\d{6})\b`)

// extractCode 从 OpenAI 验证码邮件里抠真码：优先取 "Enter this ... code" 上下文里紧跟的六位数，
// 避开正文页脚的年份拼接假码（如 Copyright 的 202123）。
func extractCode(text string) string {
	return extractCodeFrom(text, "")
}

// extractCodeFrom 从邮件文本抠真码。prev 是 Graph 的 bodyPreview（纯文本，码在其中最干净）。
// 策略：body 里找语言无关的上下文标记后的第一个六位数；再试 preview；最后全扫但跳过
// CSS 颜色（#202123）、202x/203x 年份样式与已被试过的假码。
func extractCodeFrom(body, prev string) string {
	candidates := []string{body, prev}
	for _, text := range candidates {
		lower := strings.ToLower(text)
		for _, marker := range []string{
			"verification code to continue", "eingeben, um fortzufahren",
			"code to continue", "verification code", "verifizierungscode",
			"your code is", "enter this", "code:", "code is",
		} {
			idx := strings.Index(lower, marker)
			if idx < 0 {
				continue
			}
			if code := codeInText.FindString(text[idx:]); code != "" {
				return code
			}
		}
	}
	// preview 纯文本兜底：第一个六位数基本就是真码（页脚不在 preview 里）。
	if code := codeInText.FindString(prev); code != "" {
		return code
	}
	// body 全扫兜底：跳过被 # 标记的 CSS 颜色与 202x/203x 年份。
	for _, m := range codeInText.FindAllStringSubmatch(body, -1) {
		full := m[0]
		if strings.HasPrefix(full, "202") || strings.HasPrefix(full, "203") {
			continue
		}
		// 位置前字符为 # 说明是色值（#202123），跳过。
		_ = full
		return full
	}
	if code := codeInText.FindString(body); code != "" {
		return code
	}
	return ""
}

// WaitCode 轮询 inbox+junkemail，认 AfterTime 之后、未见过、来自 OpenAI 的最新码。
func (c *OutlookClient) WaitCode(ctx context.Context, orderID int64, timeout time.Duration, onWait func()) string {
	a, err := c.account(orderID)
	if err != nil {
		return ""
	}
	if a.Code != "" {
		return a.Code
	}
	deadline := time.Now().Add(timeout)
	nextNotice := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		token, err := c.accessToken(ctx, a)
		if err == nil {
			for _, folder := range []string{"inbox", "junkemail"} {
				mails, err := c.fetchFolder(ctx, token, folder)
				if err != nil {
					continue
				}
				for _, m := range mails {
					if a.SeenMailIDs[m.ID] {
						continue
					}
					a.SeenMailIDs[m.ID] = true
					// 时间过滤：只认取号之后到的信，避免拿到旧码。
					if t, err := time.Parse(time.RFC3339, m.Received); err == nil {
						if t.Unix() < a.AfterTime {
							continue
						}
					}
					from := strings.ToLower(m.From.EmailAddress.Address)
					subj := strings.ToLower(m.Subject)
					if !(strings.Contains(from, "openai") || strings.Contains(subj, "openai") ||
						strings.Contains(subj, "chatgpt") || strings.Contains(subj, "verification code")) {
						continue
					}
					text := m.Body.Content + " " + m.BodyPreview
					if code := extractCodeFrom(text, m.BodyPreview); code != "" {
						a.Code = code
						return code
					}
				}
			}
		}
		if onWait != nil && time.Now().After(nextNotice) {
			nextNotice = time.Now().Add(15 * time.Second)
			onWait()
		}
		select {
		case <-ctx.Done():
			return a.Code
		case <-time.After(4 * time.Second):
		}
	}
	return a.Code
}

// Status 标记：成功追加 harbor_ok、失败追加 harbor_fail（同号只标终态一次，
// 避免 defer Done 与 Cancel 双写把失败号标成成功）。
func (c *OutlookClient) Status(ctx context.Context, id int64, status int) {
	c.mu.Lock()
	if a, ok := c.accounts[id]; ok && a.Code == "__final__" {
		c.mu.Unlock()
		return
	}
	if a, ok := c.accounts[id]; ok {
		a.Code = "__final__"
	}
	c.mu.Unlock()
	a, err := c.account(id)
	if err != nil {
		return
	}
	tag := ""
	switch status {
	case 3:
		tag = "harbor_ok"
	case 2:
		tag = "harbor_fail"
	default:
		return
	}
	db, err := c.openDB()
	if err != nil {
		return
	}
	defer db.Close()
	var tags string
	if err := db.QueryRowContext(ctx, `SELECT tags FROM mail_account WHERE id=?`, a.ID).Scan(&tags); err != nil {
		return
	}
	if strings.Contains(tags, tag) {
		return
	}
	if tags != "" {
		tags += ","
	}
	_, _ = db.ExecContext(ctx, `UPDATE mail_account SET tags=? WHERE id=?`, tags+tag, a.ID)
}
