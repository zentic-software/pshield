// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"text/template"
	"time"
)

// ErrNoProxy is returned when a content template uses a proxy function in a
// run without pshield-bridge (share: [net] without
// keep_proxy_env_on_share_net). The launcher skips such an entry instead of
// failing the run: the file is only meaningful when the proxy is there.
var ErrNoProxy = errors.New("pshield proxy not active in this run")

// ContentParams carries the run-specific values the content template
// functions expose.
type ContentParams struct {
	// Proxy is true when pshield-bridge runs in the sandbox; the proxy
	// functions fail with ErrNoProxy otherwise.
	Proxy bool
	// BridgeBinary is pshield-bridge's path, identical inside the sandbox.
	BridgeBinary string
	// ProxyPort is the bridge's in-sandbox port (HTTP and SOCKS5).
	ProxyPort string
	Now       time.Time
}

// ContentFuncs returns the template functions available in content mounts:
//
//	{{ connect }}     "<bridge> connect": a ProxyCommand-style stdio relay,
//	                  invoked as "{{ connect }} HOST PORT"
//	{{ proxy_url }}   http://127.0.0.1:<port> (HTTP_PROXY)
//	{{ socks_url }}   socks5h://127.0.0.1:<port> (ALL_PROXY)
//	{{ proxy_port }}  <port>
//	{{ days_ago N }}  as in environment.overwrite
//	{{ env "NAME" }}  as in environment.overwrite (not in proxy tools)
func ContentFuncs(p ContentParams) template.FuncMap {
	proxy := func(v string) func() (string, error) {
		return func() (string, error) {
			if !p.Proxy {
				return "", ErrNoProxy
			}
			return v, nil
		}
	}
	funcs := templateFuncsAt(p.Now)
	funcs["connect"] = proxy(shellQuote(p.BridgeBinary) + " connect")
	funcs["proxy_url"] = proxy("http://127.0.0.1:" + p.ProxyPort)
	funcs["socks_url"] = proxy("socks5h://127.0.0.1:" + p.ProxyPort)
	funcs["proxy_port"] = proxy(p.ProxyPort)
	return funcs
}

// ValidateContentTemplate parses content with the content functions, so an
// unknown function or a syntax error fails at load time.
func ValidateContentTemplate(content string) error {
	if _, err := template.New("content").Funcs(ContentFuncs(ContentParams{})).Parse(content); err != nil {
		return fmt.Errorf("content template: %w", err)
	}
	return nil
}

// RenderContent evaluates a content template. The error wraps ErrNoProxy
// when the template needs the proxy and the run has none.
func RenderContent(content string, p ContentParams) (string, error) {
	t, err := template.New("content").Funcs(ContentFuncs(p)).Parse(content)
	if err != nil {
		return "", fmt.Errorf("content template: %w", err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, nil); err != nil {
		if errors.Is(err, ErrNoProxy) {
			return "", ErrNoProxy
		}
		return "", fmt.Errorf("content template: %w", err)
	}
	return buf.String(), nil
}

// shellQuote quotes s for /bin/sh when it holds anything beyond a plain path,
// since ssh runs ProxyCommand through the shell.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
