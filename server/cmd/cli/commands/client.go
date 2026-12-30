package commands

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

var httpClient = &http.Client{Timeout: 30 * time.Second}

func apiGet(path string, out interface{}) error {
	return apiRequest("GET", path, nil, out)
}

func apiPost(path string, body interface{}, out interface{}) error {
	return apiRequest("POST", path, body, out)
}

func apiPatch(path string, body interface{}, out interface{}) error {
	return apiRequest("PATCH", path, body, out)
}

func apiDelete(path string) error {
	return apiRequest("DELETE", path, nil, nil)
}

func apiRequest(method, path string, body interface{}, out interface{}) error {
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("リクエストのシリアライズに失敗しました: %w", err)
		}
		payload = b
	}

	respBody, err := apiSend(httpClient, method, path, payload)
	if err != nil {
		return err
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("レスポンスのパースに失敗しました: %w", err)
		}
	}
	return nil
}

// apiError は 4xx・5xx の応答。reason はサーバが返した理由で、手前のリバースプロキシが
// 断ったとき（本文が JSON でない）は空。
type apiError struct {
	status int
	reason string
}

func (e *apiError) Error() string {
	reason := e.reason
	if reason == "" {
		reason = fmt.Sprintf("HTTP %d", e.status)
	}
	return fmt.Sprintf("APIエラー (%d): %s", e.status, reason)
}

// apiSend は payload（JSON。nil なら本文なし）をそのまま送り、応答の本文をそのまま返す。
func apiSend(client *http.Client, method, path string, payload []byte) ([]byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequest(method, baseURL()+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("リクエストの作成に失敗しました: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	if tok := authToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("APIリクエストに失敗しました: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("レスポンスの読み取りに失敗しました: %w", err)
	}

	if resp.StatusCode >= 400 {
		var errResp struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(respBody, &errResp)
		return nil, &apiError{status: resp.StatusCode, reason: errResp.Error}
	}
	return respBody, nil
}
