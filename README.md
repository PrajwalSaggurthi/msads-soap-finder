# msads-soap-finder

Find Microsoft Advertising (Bing Ads) API **SOAP** dependencies in your code before Microsoft's SOAP API is fully deprecated on **31 January 2027**.

Microsoft Learn: "The SOAP API is scheduled for full deprecation on January 31, 2027." ([Migrate to REST](https://learn.microsoft.com/en-us/advertising/guides/migrate-to-rest))

Zero dependencies. Python 3.9+. No network calls, no credentials.

```bash
git clone https://github.com/PrajwalSaggurthi/msads-soap-finder
python3 msads-soap-finder/msm.py scan ./your-repo
python3 msads-soap-finder/msm.py scan ./your-repo --format json --out soap.json --fail-on blocker
```

## Why not just grep?

- **Python:** the old SOAP package (`bingads`) and the new REST package (`msads`) install the **same** `bingads` import namespace. Imports can't tell you which one you're on; dependency files can.
- **.NET / Java:** `Microsoft.BingAds.SDK` and `com.microsoft.bingads` switched to REST in **13.0.22**, with no flag. The version number decides, including Maven `${properties}` and Gradle version catalogs.
- **Raw calls:** ETL jobs, PowerShell and YAML often post XML straight to the `.svc` endpoints.

## What this finds

| Check | Severity |
|---|---|
| `bingads` in requirements*.txt, pyproject (PEP 621 / Poetry), setup.py/cfg, Pipfile, poetry.lock, uv.lock | blocker |
| `msads` present | ok |
| `suds` / `suds-jurko` dependency | fix |
| `Microsoft.BingAds.SDK` < 13.0.22 in csproj, packages.config, Directory.Packages.props, paket | blocker (floating/unresolved: review) |
| `com.microsoft.bingads` < 13.0.22 in pom.xml (with `${prop}`), Gradle, libs.versions.toml | blocker |
| `microsoft/bingads` in composer.json / composer.lock | blocker |
| v13 `.svc` SOAP endpoint URLs (production + sandbox) in any text file | blocker |

Exit code is 1 when a finding at or above `--fail-on` (default `blocker`) exists, so you can drop it into CI. Add `msads-migrate: ignore` to a line to suppress it.

## Full kit

This is the free lite edition: dependency and endpoint checks. The paid [Microsoft Ads SOAP to REST Migration Kit](https://payhip.com/b/arQy8) adds:

- code-level checks: suds/WebFault, `ArrayOf*` and `ns3:` factory types, `['long']` response wrappers, SOAP-style keyword calls (msads methods take one request object), `ServiceClient(timeout=...)` that msads silently ignores, PHP `Microsoft\BingAds\`/SoapVar/SoapFault/GetService, WCF FaultException, JAX-WS BindingProvider casts, SOAPAction/AuthenticationToken headers
- Markdown and SARIF output plus a GitHub Actions workflow for code scanning
- a before/after migration guide for Python, .NET, Java, PHP and raw HTTP, and a migration checklist

## Limits

Pattern scanner, not a compiler: dynamically built URLs or calls hidden in wrappers can be missed. It does not rewrite code. Independent project, not affiliated with or endorsed by Microsoft.

MIT licensed.

## Other dated API shutdowns

The [API Sunset Tracker](https://prajwalsaggurthi.github.io/api-sunset-tracker/) lists every dated shutdown we track (OpenAI, Google, Shopify, Apple, Microsoft), each with its vendor source and a free scanner.
