//go:build js && wasm

// Command demo is Sentinel's detection engine compiled to WebAssembly for
// the live demo on the website: the same rules, OWASP Core Rule Set and ML
// model as the gateway, deciding requests typed into the page. Nothing
// leaves the visitor's browser. Build it with scripts/build-demo.sh.
package main

import (
	"embed"
	"encoding/json"
	"net/http"
	"strings"
	"syscall/js"

	"sentinel/gateway/internal/crs"
	"sentinel/gateway/internal/middleware"
	"sentinel/gateway/internal/ml"
	"sentinel/gateway/internal/promptguard"
	"sentinel/gateway/internal/waf"
)

// Version is set at build time.
var Version = "dev"

//go:embed crs
var crsFiles embed.FS

type result struct {
	Blocked bool                `json:"blocked"`
	Score   int                 `json:"score"`
	ML      float64             `json:"ml"`
	MLWhy   string              `json:"ml_why,omitempty"`
	Matches []waf.Match         `json:"matches"`
	Prompt  []promptguard.Match `json:"prompt,omitempty"`
	Error   string              `json:"error,omitempty"`
}

func main() {
	rules, err := waf.LoadRules("")
	if err != nil {
		panic(err)
	}
	model, err := ml.Default()
	if err != nil {
		panic(err)
	}
	engine := waf.NewEngine(rules, 5)
	if set, err := crs.LoadFS(crsFiles, "crs", 1); err == nil {
		engine.UseCRS(set)
	} else {
		println("demo: Core Rule Set not loaded:", err.Error())
	}

	check := func(method, target, body, contentType string) result {
		if method == "" {
			method = http.MethodGet
		}
		if !strings.HasPrefix(target, "/") {
			target = "/" + target
		}
		req, err := http.NewRequest(method, "http://shop.example.com"+target, strings.NewReader(body))
		if err != nil {
			return result{Error: err.Error()}
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")
		req.Header.Set("Accept", "text/html,application/json")
		if body != "" {
			if contentType == "" {
				contentType = "application/x-www-form-urlencoded"
			}
			req.Header.Set("Content-Type", contentType)
		}
		d := engine.Inspect(req, []byte(body))
		// As in the gateway: the model gives a second opinion on borderline
		// Core Rule Set detections, and blocks on its own when it is sure.
		opinion := func(text string) float64 { p, _ := model.ScoreText(text); return p }
		blocked := d.Attack && !middleware.BenignBySecondOpinion(d, engine.Threshold(), opinion)
		text := req.URL.RawQuery
		if body != "" {
			text += "&" + body
		}
		p, why := model.ScoreText(text)
		if p >= 0.9 {
			blocked = true
		}
		// /api/chat stands for an AI endpoint (prompt_guard.paths in the
		// gateway), where prompt injection is checked as well.
		var prompt []promptguard.Match
		if strings.HasPrefix(req.URL.Path, "/api/chat") {
			fields := promptguard.Fields([]byte(body))
			for k, vs := range req.URL.Query() {
				for _, v := range vs {
					fields = append(fields, promptguard.Field{Name: k, Text: v})
				}
			}
			g := &promptguard.Guard{Threshold: 5}
			if pr := g.Inspect(fields); g.Attack(pr) {
				blocked, prompt = true, pr.Matches
			}
		}
		if d.Matches == nil {
			d.Matches = []waf.Match{}
		}
		return result{Blocked: blocked, Score: d.Score, ML: p, MLWhy: why, Matches: d.Matches, Prompt: prompt}
	}

	js.Global().Set("sentinelCheck", js.FuncOf(func(_ js.Value, a []js.Value) any {
		arg := func(i int) string {
			if i < len(a) && a[i].Type() == js.TypeString {
				return a[i].String()
			}
			return ""
		}
		b, _ := json.Marshal(check(arg(0), arg(1), arg(2), arg(3)))
		return string(b)
	}))
	js.Global().Set("sentinelVersion", Version)
	if f := js.Global().Get("sentinelReady"); f.Type() == js.TypeFunction {
		f.Invoke()
	}
	select {}
}
