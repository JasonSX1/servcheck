import argparse
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    report = args.report.resolve()
    results = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        for name, width in (("desktop", 1366), ("mobile", 390)):
            page = browser.new_page(viewport={"width": width, "height": 1000})
            requests = []
            page.on("request", lambda request, captured=requests: captured.append(request.url))
            page.goto(report.as_uri(), wait_until="load")
            assert page.locator("h1").inner_text() == "servcheck"
            assert page.locator("tbody tr").count() > 0
            assert page.locator("script").count() == 0
            assert page.evaluate("window.__servcheck_xss === undefined")
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            page.locator("details summary").first.click()
            assert page.locator("details").first.get_attribute("open") is not None
            assert not any(url.startswith(("http:", "https:")) for url in requests)
            page.screenshot(path=str(report.with_suffix(f".{name}.png")), full_page=True)
            results.append(
                {
                    "viewport": name,
                    "width": width,
                    "rows": page.locator("tbody tr").count(),
                    "details": "passed",
                    "injection": "absent",
                    "external_requests": 0,
                }
            )
            page.close()
        browser.close()
    report.with_suffix(".browser.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
