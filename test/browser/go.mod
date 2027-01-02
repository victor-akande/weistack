module github.com/victor-akande/weistack/test/browser

go 1.26.0

require (
	github.com/chromedp/cdproto v0.162.7
	github.com/chromedp/chromedp v0.25.0
	github.com/victor-akande/weistack v0.0.0
)

require github.com/go-json-experiment/json v0.0.0-20260213210345-44df1a37e875 // indirect

replace github.com/victor-akande/weistack => ../..
