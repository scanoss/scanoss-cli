# End-to-end run on real dependencies

Small projects with real, vulnerable dependencies, each in two forms: one that calls the vulnerable
code (`*-reach`) and one that uses the same dependency without calling it (`*-unreach`). `cards/`
holds the cards the generator wrote for those advisories on 2026-12-06 (vuln_rules), validated
against the stored graphs. `run.sh` downloads the dependencies (Go modules, PyPI wheels, Maven sources
jars, npm packages), runs `scanoss-cli vulnerabilities reach` on every project and compares the verdicts with
`expected.txt`. It needs `go`, `python3`, `mvn` and `npm`, and is not part of `go test`.

| Project | Dependency, advisory | Expected | Why |
|---|---|---|---|
| go-reach | jwt v3.2.2, GO-2025-3553 | reachable | `jwt.Parse` reaches `ParseWithClaims` |
| go-reach | yaml.v3, GO-2022-0603 | reachable | calls `yaml.Unmarshal` |
| go-unreach | same two | unreachable | only signs tokens and writes YAML |
| go-dead | same two | jwt unknown (`only_from_uncalled_code`), yaml unreachable | parses tokens only in `deadVerify`, which `main` never calls |
| go-jwt5 | jwt/v5 v5.2.1, GO-2025-3553 | reachable | the `#v5` rule of the card (every affected package gets a rule) |
| go-jwt5-chained | same | reachable | `jwt.NewParser().ParseUnverified(...)`: a method on a call result (reach#77) |
| py-reach | pyyaml 5.3.1, GHSA-8q59-q68h-6hv4 | reachable | `yaml.load(..., Loader=FullLoader)` |
| py-reach | requests 2.30.0, GHSA-j8r2-6x86-q33q | conditional | `requests.get` reaches the `requests.api.request` trigger; the card's `allow_redirects` condition arrives through `**kwargs`, so no constant decides it |
| py-unreach | pyyaml 5.3.1 | reachable | **over-report**: `safe_load` calls `yaml.load`, a trigger with no `Loader` condition on the card |
| py-unreach | requests 2.30.0 | unreachable | not imported at all; the card's `Session.rebuild_proxies` and `Session.resolve_redirects` resolve to `SessionRedirectMixin`'s methods (reach#89), so the card is complete. A card that stayed partial would still be `unreachable/dependency_not_entered` (reach#88) |
| java-reach | unboundid-ldapsdk 3.2.0, GHSA-qwq9-8rpf-8mp7; vertx-web 3.9.3, GHSA-vjw7-6gfq-6wf5 | reachable | `LDAPConnection.bind`, `StaticHandler.create` |
| java-unreach | same two | unreachable | parses DNs, routes without a static handler |
| npm-transitive-reach | qs 6.7.0 (express 4.17.1 → body-parser 1.19.0 → qs), GHSA-hrpp-h998-j3pp | reachable | `express.urlencoded({ extended: true })`: body-parser's `extendedparser` calls `qs.parse`. The app never requires qs; the chain crosses two dependencies (reach#101) |
| npm-transitive-unreach | same | unreachable | same lockfile, but only `express.static` behind a plain `http` server: no body or query parsing |

The qs card is vuln_rules' `cards/javascript/npm/qs/GHSA-hrpp-h998-j3pp.cards` (vuln_rules#88).

GHSA-6757-jp84-gxfx (pyyaml, fixed in 5.3.1) is in `cards/` and must not apply to 5.3.1.
