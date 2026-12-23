# Changelog

All notable changes to this project will be documented in this file.

## Unreleased

[dac3cf3](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/dac3cf313da3389c8ba4f6e7f5589f821187abef)...[4af10c0](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4af10c0daad357758d44c97a04710487b367aeb0)

### Bug Fixes

- Clear secret-scan false positive and refresh advisory-affected deps ([`4af10c0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4af10c0daad357758d44c97a04710487b367aeb0))

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`4cacd7c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4cacd7cfcb66016907eb27739153ce22c825194b))

### Features

- Add Wazuh 5 enrollment-token support ([`241416d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/241416de484a00bcd7cc60e5af0c111510d6f331))

## 0.5.1 - 2026-12-04

[01b1be0](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/01b1be02421ac014dbd6f7b79796504ab1deac80)...[dac3cf3](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/dac3cf313da3389c8ba4f6e7f5589f821187abef)

### Bug Fixes

- Resolve PSScriptAnalyzer SAST findings ([`5e94f7b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5e94f7b52e408c07e0affbb549746aeec8919aed))
- Test windows scripts against PR branch utils ([`09c3e72`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/09c3e72959c155eea847c098753d9912441a10cf))
- Pass env vars via workflow env blocks in script tests ([`8b9df91`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8b9df9189708f5c813f2e747877e2ecfe0aec293))
- Deduplicate shared utils bootstrap in windows scripts ([`fa8d5dc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fa8d5dc91f7294f3889dc63c9263b8fdcc9ac9d9))
- Verify utils.ps1 checksum before sourcing it ([`6c2dcbe`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6c2dcbecc6a14fa8d04e86c8821fe9ff5fba7c5e))
- Bump crates and ignore advisories without a safe upgrade ([`9ccdd3d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9ccdd3d7083f63bc73346f7e3ed0201ebefc6643))
- Exit with non-zero status code on enrollment error ([`c54a853`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c54a853e1e4d57222dba418f5318dbf876c2e441))
- Resolve SonarQube findings ([`5eaaf9b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5eaaf9b9262b76e59979369fcf2ad8565c08595c))
- Harden Windows key ACLs and stabilize tests ([`591da16`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/591da1678540e14ffc8a9a3746fa06693e7c308f))
- Ensure <agent_name> anchor in existing enrollment block ([`44f83d9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/44f83d981f3e451c3ffa5f8d7362a0dbdac8ce2a)), Refs #437
- Ensure <agent_name> anchor in existing enrollment block ([`b826635`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b826635167cd804e801b4042283c13dc63040600)), Refs #437
- Ensure <agent_name> anchor in existing enrollment block ([`453f380`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/453f3802f07dffd5868ad7c6249d26fa57b3c475)), Refs #437
- Address PR #438 review comments ([`bb33df6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/bb33df6154c4b371af309930f04345eb730af0c6)), Refs #437

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`785022f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/785022fb68f155df5dc716778173aa4e491b2626))
- Update CHANGELOG.md and checksums [skip ci] ([`370f17e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/370f17ec6ab89d070cbed4d9809b819745ab5349))
- Update CHANGELOG.md and checksums [skip ci] ([`be92623`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/be9262385ebb694a5a5afebc69bace37ac005314))
- Update CHANGELOG.md and checksums [skip ci] ([`e374b1c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e374b1c29ed9e3f00e33ce3518754ba6a896e2bb))
- Update CHANGELOG.md and checksums [skip ci] ([`fa6690d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fa6690db101f7a4fa439c48316cfe63a1bdfefb7))
- Update CHANGELOG.md and checksums [skip ci] ([`34a71f2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/34a71f23821a4026ad90802a34bf2f5727efe838))
- Update CHANGELOG.md and checksums [skip ci] ([`63128dc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/63128dc0ef8556fab93c080e74a5499115cd26c3))
- Update CHANGELOG.md and checksums [skip ci] ([`0e83990`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0e839903b28fbb09717744f3b6e3daca11106f6f))
- Update CHANGELOG.md and checksums [skip ci] ([`7ad8397`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7ad839738df56abc77a1b66c9bf41d13c1967d2e))
- Improve formatting with prettier formatter ([`78d6ac9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/78d6ac9e2d8b6527012a66807573bc6863b1c6f3))
- Migrate documentation to the org SDLC standard ([`4561a16`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4561a1681863943aa0a9e551c4899d8927469ca1))
- Fix getting-started links after docs migration ([`682601a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/682601a8b9fdc8936570ae3d46ed86c7678c7403))
- Update CHANGELOG.md and checksums [skip ci] ([`b535460`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b53546079523ddc93e4290c74ae86e5c3d63f5fd))
- Enhance documentation formatting ([`3fcbf67`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3fcbf67f7e9247291c78eae0dac0486dd0151818))
- Update CHANGELOG.md and checksums [skip ci] ([`d163437`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d163437b291a8dc0760630c31b086805c72ffa32))
- Reference PR 374 in solution implementation ([`a986130`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a9861306863ff333d8674b4c542b59828b37a402))
- Add SAST workflow badge and use permalinks in ADR ([`3f0f90a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3f0f90a895881e4196d37811bf8089b3e00bac35))
- Update CHANGELOG.md and checksums [skip ci] ([`a2046c6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a2046c69faaba73dbc8d53cf646cba3ebf6a3405))
- Mark ADR-0001 as accepted after merge ([`486ca57`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/486ca57bf1485843cc6c1abad0e5d1bea8f01f22))
- Update CHANGELOG.md and checksums [skip ci] ([`d9b12e1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d9b12e18e5a6203a693ab161e6bb6136e03d3e01))
- Update CHANGELOG.md and checksums [skip ci] ([`c28f1b7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c28f1b7e6a32b748a1ac1d78e33375b13fc01ae5))
- Update CHANGELOG.md and checksums [skip ci] ([`d16567d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d16567d3a2b51959a0267cf904bd95164b52829c))
- Update CHANGELOG.md and checksums [skip ci] ([`519b2f3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/519b2f3de88a6522a81ad00b35ffd46655d01ebd))
- Update CHANGELOG.md and checksums [skip ci] ([`4af5084`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4af5084b68ec8f4020592129ebee5170f8822358))
- Update CHANGELOG.md and checksums [skip ci] ([`5e7b57b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5e7b57bc26e41ad31a1d66c5dae8154e2ca3af1b))
- Update CHANGELOG.md and checksums [skip ci] ([`5fcbad7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5fcbad79a1bd83e4267ee4860f0f717ac0136316))
- Update CHANGELOG.md and checksums [skip ci] ([`359c0f8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/359c0f8b4d5ceeadd0fd73ff076ebcb0e335583b))
- Update CHANGELOG.md and checksums [skip ci] ([`1299f68`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1299f68d5d6d9ebe6079fe919cf0327fcdcc6fc7))
- Update CHANGELOG.md and checksums [skip ci] ([`ec793a1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ec793a1aeabbc5decb736c0ba767be646ccd9781))
- Update CHANGELOG.md and checksums [skip ci] ([`80e7c5b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/80e7c5bc24cc2e8ab08c30cea1be865a731ab3e2))
- Update CHANGELOG.md and checksums [skip ci] ([`a120ea8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a120ea82112ef9ee33a041c2bd58b98eb330787f))
- Update CHANGELOG.md and checksums [skip ci] ([`e842a8c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e842a8c7c814a5248cc9614162175f1ca28c0988))
- Update CHANGELOG.md and checksums [skip ci] ([`016ecb3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/016ecb302bf55850b6c6ee2433fb52ca4edacd9a))
- Update CHANGELOG.md and checksums [skip ci] ([`587a153`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/587a153adb5814980d6be0ffcc864a9e807db931))
- Update CHANGELOG.md and checksums [skip ci] ([`85ffb8c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/85ffb8c394ffcb5ba8d490e0921c2a1f718b14fc))
- Add ADR-0002 for non-zero exit code on client enrollment error ([`fc48135`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fc48135bc85f359a9ede7920c173edea7f7d861c))
- Import ADRs and runbooks from Confluence ([`ba6d2f0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ba6d2f0e4b412429b84fc64c32ec6362d45cdd25))
- Reference PR #414 in ADR-0010 solution implementation ([`db7cfc3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/db7cfc3d825565340a8c85b3a135f779961a6a48))
- Reflect history:false current-tree scan in ADR-0010 ([`2a4b10a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2a4b10ac6804a06cf7621e3764b386b64538749b))
- Update CHANGELOG.md and checksums [skip ci] ([`6913da0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6913da0b7a2408923e0463065ab5f08aa3868e05))
- Update CHANGELOG.md and checksums [skip ci] ([`254846c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/254846cdadaca9635923ec320b37c0bc26405f2e))
- Update CHANGELOG.md and checksums [skip ci] ([`6f89012`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6f89012d8d967e0c8f5aa3274e6cc413e5393632))
- Update CHANGELOG.md and checksums [skip ci] ([`564bed2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/564bed2fd26c6138006dfb137b882b7ccd651dbe))
- Update CHANGELOG.md and checksums [skip ci] ([`5ab90a3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5ab90a37452cc6fb0d4d36ae6e127f94433cdf93))
- Update CHANGELOG.md and checksums [skip ci] ([`aaaafe7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/aaaafe757887ebfd072eee304458d21d62fb913c))
- Update CHANGELOG.md and checksums [skip ci] ([`3e1a9a8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3e1a9a81f48dd37fe86d5289f7037e3741f4565d))
- Update CHANGELOG.md and checksums [skip ci] ([`00d545d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/00d545d56337a5910f8cc1853704d5d61425bb78))
- Update CHANGELOG.md and checksums [skip ci] ([`ef658e3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ef658e3f5a862b48b0f9aa56edfa5a7bab071141))
- Update CHANGELOG.md and checksums [skip ci] ([`875221e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/875221e99378c3c6d4433f8aa626b2e5f5618cdb))
- Update CHANGELOG.md and checksums [skip ci] ([`a619318`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a6193189b6c0b0848b3fa6a61fb860c21565886f))
- Update CHANGELOG.md and checksums [skip ci] ([`1138836`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1138836a782368abe581ccb22b77f6fa2f31161b))
- Update CHANGELOG.md and checksums [skip ci] ([`dc3c1a0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/dc3c1a0a1a0a117d2e3cd648430b025e4150c04b))
- Update CHANGELOG.md and checksums [skip ci] ([`ecb25b5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ecb25b583d2abf42ba070d999dcdc08b87a0cc90))
- Update CHANGELOG.md and checksums [skip ci] ([`42a5ff1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/42a5ff15673cb2c5e3dad2632570cae0f5747a91))
- Update CHANGELOG.md and checksums [skip ci] ([`d6db669`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d6db6699c919c138558f3c1723063c05087aa405))
- Update CHANGELOG.md and checksums [skip ci] ([`3229eba`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3229eba24411119cfeb0c4a5f84350c39a4c1028))
- Update CHANGELOG.md and checksums [skip ci] ([`60f4c5b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/60f4c5bc71f1f876b4a49bbb2bbe5e6a41b36f18))

### Features

- Add SAST workflow ([`7da2c20`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7da2c206d436392fa6b5bc201fa9d6f51419685e))
- Generate CycloneDX SBOM in CI ([`c0f331f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c0f331fbe54d9b1945a35f86d335a40e9aadf2fd))

### Miscellaneous Tasks

- Ignore rustls 0.21 TLS advisories ([`1e7ab40`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1e7ab40a10088c2e4ad768e966867ef908fffc57))
- Address lightbridge review comments ([`0c1444d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0c1444d2245795e6f4183932033427accc39719a))
- Remove clippy/shellcheck/psscriptanalyzer (moved to SAST) ([`056a3fe`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/056a3fe5dca964863c04a985a456947fd9f5e179))
- Ignore rustls-webpki emSign advisories ([`21a864f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/21a864f8b23a23d0f50e6f0f6d63bd8c1d4fb056))
- Only run scanners for their language's changed files ([`13c13a7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/13c13a75c50b9f82e62bceb148ce254051b12684))
- Standardize issue and PR templates with other repos ([`f6c6ff8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f6c6ff860189a1e55d60879feecc9729f766f161))
- Skip crate builds on README-only changes ([`c802889`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c80288997088953eb438c40ca413ad336a23bb4c))
- Fix dependabot pipeline failures ([`7b5af63`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7b5af63d318b93f76670d98009cd90abe0c93622))
- Fix action version comments to satisfy zizmor ref-version-mismatch ([`1793e9c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1793e9cc56ec4629eac16fc39eb724dd7fe88bb2))
- Reuse a single branch for changelog/checksums PR ([`89edf96`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/89edf9668f342a39defd76a9b9b48b9f381bd2ee))
- Use shared gitleaks secret-scan workflow from ci-cd-templates ([`bba5a4b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/bba5a4b095d906dc6f6bf009f9dff9b1abeb8056))
- Scan current tree only in secret-scan job ([`9093c5e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9093c5e18b06f420a0c53f777160632a82077ce3))
- Run client tests on windows-latest ([`5661dbf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5661dbfb4103adb3347d2186188799f60adabd1b))
- Allow third-party linker warnings in windows job ([`7d9c6e2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7d9c6e2f7f9e3e39d0a6ec21c36c3a48c8b36537))
- Accept RUSTSEC-2026-0543 (chrono unmaintained) ([`5f97109`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5f97109c4ce8069fedad2f639c297eeb0cfcc9b5))
- Tolerate Homebrew post-install failures for openssl@3 ([`5537164`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/553716468d10b59682a04620135c1aeb61adc1f4))
- Default WOPS_VERSION to 0.5.1 ([`f0ae0cf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f0ae0cfc46ec3fe81c239ffda6a5aa707ef61635))

### Testing

- Add Rust test coverage reporting for SonarQube ([`98e43a0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/98e43a02ed3e35295c58ecd5aa0f04cb3efc619c))
- Add private key ACL regression test ([`cdafaa3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cdafaa33e69c46a80ace53353764a2489c0f424c))
- Surface ACL probe errors instead of swallowing them ([`4bfdee6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4bfdee66c61757b4e83882f2a90091fd255c0938))
- Avoid polluted PSModulePath when probing the ACL ([`e92da50`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e92da50018de1524f5975fb531eca7d031731e2c))

## 0.5.0 - 2026-09-16

[70e70b2](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/70e70b2d22e6209c1b652aabed9d4af20d146096)...[01b1be0](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/01b1be02421ac014dbd6f7b79796504ab1deac80)

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`f74c4da`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f74c4dab716db338fbc4d926d9883c1d2e7a5244))

## wazuh-cert-webhook-0.5.0 - 2026-09-16

[16ddc38](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/16ddc38a91b4875ab2ef06f7f1d84abf29c1ad3a)...[70e70b2](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/70e70b2d22e6209c1b652aabed9d4af20d146096)

### Bug Fixes

- Pin reusable workflow to full commit SHA for security ([`528f344`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/528f344b2cd591886ad4989fb9c45f30714f9464))
- Add not_after_unix field for certificate expiration tracking ([`26debd7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/26debd778e85462e3f4bfda71b85588115fb9429))
- Update CSV parsing and PostgreSQL queries for certificate expiry handling ([`7b865bc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7b865bcd4466079d8af2ca33dd824acef99af452))
- Address review comments from @mbiti2 ([`345d51d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/345d51df27b67f23283c6e34b25365d4a6316cc0))
- Address comments from @stephane-segning ([`8cad052`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8cad052239870bd6caa04c2c2a581b6ffc20afa0))
- Add not_after_unix field to ledger_event and ledger_entry inserts in postgres migration ([`73c0d45`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/73c0d455e763ebab3aa71e36d6e8190b4eab086a))
- Resolve SonarQube code smells ([`f62e36f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f62e36f0a1d3a77be48a64f6f905fee532d3ddea))
- Update rustls version and improve error logging format ([`b344f79`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b344f791f37bdf62ebf7e6952daa8fb196d87686))
- Simplify conditional logic in serve_callback function ([`4d8ad54`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4d8ad5400bd67682eb35d1a62071b53edadcf58e))

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`3c56586`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3c56586ddbb42f1cd1fbbc7d075cad6b8bb0ce09))
- Update CHANGELOG.md and checksums [skip ci] ([`e4b1c1c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e4b1c1cb25ebc8031a390b23b309b75195687067))
- Update CHANGELOG.md and checksums [skip ci] ([`43cb44c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/43cb44c56ff302cdd18f5b7cc7fda45804543e4a))
- Update CHANGELOG.md and checksums [skip ci] ([`b174267`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b1742677201171542752aff9b053d6b1abb8dc48))
- Update CHANGELOG.md and checksums [skip ci] ([`a1470ed`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a1470ed19210b68de643dd3a3434924ad3936aa0))
- Update CHANGELOG.md and checksums [skip ci] ([`f3d11df`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f3d11dfb48a10859a8318c1cb0550254341ffb85))
- Update CHANGELOG.md and checksums [skip ci] ([`ad9e577`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ad9e5778b09d137c8e82ab7f962bb681a35e8d4b))
- Update CHANGELOG.md and checksums [skip ci] ([`44adca2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/44adca2b9380968cd4e5f9121ba51c4c2b350c26))
- Update CHANGELOG.md and checksums [skip ci] ([`65dd63b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/65dd63b22a22fb1cf5db68f65af0c4b3fe101141))
- Update CHANGELOG.md and checksums [skip ci] ([`7792ffc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7792ffc0170ac10b1cc96d5818c65d40c7a12d3f))

### Features

- Integrate SonarQube scan into CI workflow ([`bb79ca8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/bb79ca8f7043733666b626a77357bdbd734f4e74)), Closes #323

### Miscellaneous Tasks

- Add zizmor ignore for inherited secrets in reusable workflow ([`ab64dfa`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ab64dfa4eeb2d9d98313ca1cd0518ebaca32780d))
- Add NOSONAR ignore to bypass SonarQube inherited secrets rule ([`3bbacd3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3bbacd3503645adb0a434c2bcefb9f5f2ff70a9d))
- Remove develop branch from workflow triggers ([`70ffed7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/70ffed772f6f7e6b6ea6bea3955bc0212fa93d64))
- Replace secrets inherit with explicit SonarQube secrets ([`e55b7b2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e55b7b22463e0704cb18bd60ac91bdf8c4e86d50))
- Remove unnecessary contents permission from sonar workflow job ([`47298f0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/47298f052ce3fc612000ba8fe48541b02cf0a672))
- Refactor permissions to top-level to satisfy Zizmor and remove redundancy ([`b9082ab`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b9082ab836fdcc9a40f22047c19e6dea5f729c4c))
- Bump version to 0.5.0 ([`dbf7873`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/dbf7873324d8c1bf62dfa6615cd12c0662b7cd7b))
- Bump helm chart versions to 0.5.0 ([`fc1e460`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fc1e460c3721428805dbff430959413f60940792))
- Bump version to 0.5.0 in scripts and workflows ([`1e578e9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1e578e97b0b42a34bb6d6337838c6856497d0052))

## wazuh-cert-webhook-0.4.6 - 2026-08-28

[b5e1e44](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b5e1e4413aa91f1b309e141433cacb4cfdf71941)...[16ddc38](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/16ddc38a91b4875ab2ef06f7f1d84abf29c1ad3a)

### Bug Fixes

- Update GitHub Actions workflow to trigger only on main branch and enhance Makefile for gem cache initialization ([`775b237`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/775b237bf1d9c049647e36b5d21b40c059cab64a))
- Improve Helm chart artifact fetching in GitHub Actions workflow ([`1abb3e6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1abb3e6de01c98d5436da21ed7f4d9c180c560bd))
- Improve error handling for gh-pages branch check in GitHub Actions workflow ([`ff2fedd`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ff2fedd83ef6ad480e1cf2d477f1ed6ca3f51866))
- Remove unnecessary setup for Pages in GitHub Actions workflow ([`5ab6d55`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5ab6d551b9c46cdfef89d2c2673fbcb7f395e8a6))
- Resolve lint pipeline failures ([`1935197`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1935197f02759260366174a0efadd1f68f72cc78))
- Healthcheck liveness + remaining lint blockers ([`6a9df55`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6a9df551d605432df05c9b33e7cfac92338087a0))
- Annotate cache-poisoning in build-nginx-sidecar ([`afcfa15`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/afcfa15ce218c9d888c9179a5dedd40090c34536))
- Propagate ledger read errors and handle empty DATABASE_URL (#292) ([`6425a89`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6425a8965b21c5def8a58826df167cd61281c7f1))
- Address review P2s; rename migrate to migrate-v1 (#292) ([`93033c3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/93033c3ce09fb932ecd7e24ab2e7f3326d0644af))
- Re-sync CRL cache on listener reconnect; 500 on empty fallback (#294) ([`caecacc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/caecacccd670b055a10b49787784c350bb8a566d))
- Address CRL review comments and model feature cleanup (#294) ([`ebcb7ec`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ebcb7ecce0fb166a843b7bf10e938f653809f348))
- Use static SQL for ledger reads (sqlx 0.9) ([`9789dd8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9789dd83497c859919cedfbabe2b687548cfbf35))
- Set agent name in-process instead of shelling out to gsed (#169) ([`ad83874`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ad83874d7e435ceafa3f5675fb0651ecb4bb6e7f))
- Enhance replace_tag function to return success status and improve error handling ([`05b647d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/05b647df89da182194cad8ad172e4d37d75d1554))
- Add --clobber option to gh release create command ([`7da8704`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7da8704465ea0dfd747c1a55ff274026702644a9))
- Add --clobber option to gh release upload command ([`3436971`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/343697183d8e14ad63fe2413a93001d59f39992f))
- Mount model crate migrations dir (#296) ([`ef1bcc2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ef1bcc2e2e862f626b748b28bd66567bf45934bb))
- Spool busy-loop, in_progress stall, compose guidance (#296) ([`cc35e6b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cc35e6b2ab4861cb9ad3b648d41e772446591542))
- Process spool snapshot once per cycle; create DLQ dir (#296) ([`632d5c2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/632d5c2bf97663b67998a4d29c99ae6ea1f99b27))
- Retry failed spool items next cycle (#296) ([`2956cfe`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2956cfe11fc612c8d1eb869da99ae5921d58980a))
- Retry failing evictions within TTL next cycle (#296) ([`029193a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/029193a7d90616aa62a9e82ccb97f7e0af3a44e5))

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`8ea9f96`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8ea9f9617d0f8a46d642160dc5429f7e21ecf916))
- Update CHANGELOG.md and checksums [skip ci] ([`dfa67c6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/dfa67c6a3f8f1a9ce90576ca7a7d6adf3871b4e9))
- Update CHANGELOG.md and checksums [skip ci] ([`769589b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/769589bf016b1183964bc615d2cc6e56c9bc859f))
- Update CHANGELOG.md and checksums [skip ci] ([`afe84bf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/afe84bf1e21a9798e04745c88d85072ee7cfa24c))
- Update CHANGELOG.md and checksums [skip ci] ([`6ed755a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6ed755aa7aa08b706f781e18187693f8c2034d93))
- Update CHANGELOG.md and checksums [skip ci] ([`d756227`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d7562276893ebec68bb2fc405b7c0967b9b4913d))
- Update CHANGELOG.md and checksums [skip ci] ([`0517a74`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0517a74b20741776a1fc93da30f4b2b4c56d79af))
- Update CHANGELOG.md and checksums [skip ci] ([`c2a111b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c2a111b12a5d26666ce59ef92f804d1a62c24c7f))
- Update CHANGELOG.md and checksums [skip ci] ([`cbc8f88`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cbc8f8822a1e32d8ca14ac1f37910ff013b6da34))
- Update CHANGELOG.md and checksums [skip ci] ([`39cd1b6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/39cd1b6cf02edcaa74aa231816e3aa0dab256146))
- Update CHANGELOG.md and checksums [skip ci] ([`c995b01`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c995b0122a20dbdb4e984af66243a1efb0fe93b7))
- Update CHANGELOG.md and checksums [skip ci] ([`3d20497`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3d204977958d408740e73365bc59d438ab1abff4))
- Update CHANGELOG.md and checksums [skip ci] ([`ea4ecab`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ea4ecabd1b60857b0df17b8b5765c3af5dcaa11d))
- Update CHANGELOG.md and checksums [skip ci] ([`313f42c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/313f42c36b14286c0c4bb323249c037e4799ffa0))
- Update CHANGELOG.md and checksums [skip ci] ([`5d4b006`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5d4b006ec88b7732e94b550dc7978ee72f6f2bd7))
- Update CHANGELOG.md and checksums [skip ci] ([`63ff9c1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/63ff9c12671ca75147481fcb49598770b055d29c))
- Update CHANGELOG.md and checksums [skip ci] ([`814be69`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/814be6988cb3c8b6241f69dc9c9cfa6a201e957c))
- Update CHANGELOG.md and checksums [skip ci] ([`1e08efd`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1e08efd27fc26f1c5d75ee3e501b5c0fef5d2742))
- Update CHANGELOG.md and checksums [skip ci] ([`907eb33`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/907eb33f2cabcd745e6037973fb73d6c3c3d1ddc))
- Update CHANGELOG.md and checksums [skip ci] ([`f2cbb89`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f2cbb8911f63211c69af7547062ccf4588c4ad02))
- Update CHANGELOG.md and checksums [skip ci] ([`e65fa39`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e65fa39edc9e8e7fd7e00d54a1c4ffd6d20420e4))
- Update CHANGELOG.md and checksums [skip ci] ([`2ac61b6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2ac61b63d3edd3eb21ff7805a445c73a013d2128))

### Features

- Add Jekyll site configuration and documentation structure ([`a2260f5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a2260f5fb8b7a6c2d37f54459c01c7c8ca496c3e))
- Feat: update GitHub Actions workflow and permissions for Jekyll site deployment ([`abd9a82`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/abd9a8285df50c4cf12c9357e069404c493207f1))
- Enhance GitHub Actions workflows for Helm chart deployment and Jekyll site integration ([`7a2e10d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7a2e10d23d77fd719d93338fcc3d39fae488b1d8))
- Replace CSV ledger with PostgreSQL backend (#292) ([`0083133`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0083133e934e759d0a25c53a420b62b04c137a49))
- CRL storage to PostgreSQL (#294) ([`7e90546`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7e90546d7212e8813589c60d81f7e6a3bd7a20c9))
- Use unwrap infaillable for random number generation and pgnotify() for notification channel ([`24094fe`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/24094fefe60aafcd10152615fdb9f407540ab6da))
- Spool to PostgreSQL (#296) ([`ee6f1b9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ee6f1b9b79788591a12e36da244a69ef7d593444))

### Miscellaneous Tasks

- Harden GitHub Actions workflows ([`99603d1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/99603d1d6fb165f35b0ad080eb92a9661b867ea8))
- Fix actionlint shellcheck on gh release step; correct checkout version pin ([`aac3bd8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/aac3bd8b4529da3cb10d41995cc3af8181c8a02a))
- Empty line to trigger release job ([`2c5d16f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2c5d16fa4f708b8fb209502a8e43b8110fe905d8))

### Refactor

- Rename migration commands to meaningful names ([`c962671`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c962671472d5035efd17cdda50499c4ac337152f))
- Clean up CRL module and error mapping (#294) ([`038c065`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/038c06556d48f10c0afda9c81bf497861b2fa4ce))
- Make sqlx an optional dependency (#294) ([`3aea1af`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3aea1af3efd0667b0708577862e36fcb085e40ad))

## 0.4.6 - 2026-07-31

[c7f2bb3](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c7f2bb303ad4ab5a6bfbe4f5148fe04acbe84287)...[b5e1e44](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b5e1e4413aa91f1b309e141433cacb4cfdf71941)

### Bug Fixes

- Remove unused Keycloak admin credentials from values.yaml ([`7431328`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7431328f87cb4c2b63c7520ed2384f8b40273560))

## wazuh-cert-server-0.4.6 - 2026-07-31

[15f618f](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/15f618f769a61449d856cd91a5457dc22603266a)...[c7f2bb3](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c7f2bb303ad4ab5a6bfbe4f5148fe04acbe84287)

### Bug Fixes

- Update migration container configuration to use correct image paths and secret references ([`2138204`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2138204d231902d9f294d5f69afc5895d0119853))
- Update migration container image repository and tag to use specific values ([`9269b89`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9269b8952c2efcb17ca440c2af361b8bb1c2b7ef))

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`28b39a9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/28b39a9c6325085de8e0aabfb9e8f3d44b1b2e57))
- Update CHANGELOG.md and checksums [skip ci] ([`ddda99a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ddda99ae8e9b3e7f7925ffabb640cec4e225001e))
- Update CHANGELOG.md and checksums [skip ci] ([`742b7f5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/742b7f5071dda37ce308e779002c22c03f4638ee))
- Update CHANGELOG.md and checksums [skip ci] ([`879beaf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/879beaf00fd5c6819ccee9f2bbaae7f7503d5ef0))

### Features

- Add migrate-ledger-v2 script for enhanced CSV migration ([`697e7f2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/697e7f213b6a04b2b0f0fa12d944ff30394dfbae))
- Implement agent name backfilling from Keycloak ([`becab79`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/becab79b314cff8116a3dfbfc383055aa29ba769))
- Remove legacy migrate-ledger.sh script ([`f60c1bd`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f60c1bd51709ddea34cdecc83e59c277df2ed991))
- Enhance migration process with detailed match statuses and server command integration ([`355f44b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/355f44bf18e258bb20a60630a6867fb12e7c0edf))
- Enhance agent listing with pagination and total count handling ([`0296c8e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0296c8ea0da1264a69ba76921ce66a1a03064639))
- Add migration service with Keycloak integration and user representation model ([`0c6297c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0c6297cfc83908c1703454d5262832567ec15cff))
- Add migration container configuration with environment variables and apply cargo clippy ([`9f863b7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9f863b7ef126d24a6facbe4f74f7c3c25f8ab758))

### Miscellaneous Tasks

- Update version to 0.4.6 across configuration and script files ([`39e93ed`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/39e93ede65caad1b0675c60a7cb85faa7b0cc3a1))

## wazuh-cert-webhook-0.4.5 - 2026-07-20

[4010e6f](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4010e6f4d0b70dad2cdd195dbe9042707c53f191)...[15f618f](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/15f618f769a61449d856cd91a5457dc22603266a)

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`33ef84c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/33ef84c139ab104cd233559219d883b7db43580f))

### Miscellaneous Tasks

- Update version to 0.4.5 across all relevant files ([`32ef001`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/32ef0018daf334348787073c334c9d1ff8073daf))
- Add webhook directory to build paths and update image tag pattern ([`ac03fea`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ac03fea65f2dbc0a28921aeac11916fabb9a7a86))

## wazuh-cert-webhook-0.4.4 - 2026-07-17

[45d3fb7](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/45d3fb7f1d75890e3a455332241634800f35ed30)...[4010e6f](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4010e6f4d0b70dad2cdd195dbe9042707c53f191)

### Bug Fixes

- Restore long-poll, use fairing for ETag extraction, harden error paths ([`eb5eb6e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/eb5eb6e0546d643e22ba36c2f67e82f9b5ec4110))
- Add non-root USER to nginx sidecar Dockerfile (Trivy DS-0002) ([`0e53462`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0e53462a01fecf084cd21da0e7dda6150975597c))
- Create nginx cache dirs and chown /run before USER switch ([`214268d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/214268d3b1ccf279d5cde842957e447f0571a920))
- Export env var defaults so envsubst can substitute them ([`6572544`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/657254428087b9b9567bcc81ab060e7d5b33f2b5))
- Skip eviction for user-update events when user is being enabled ([`5199248`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/51992483f5257e1a9a1efcf72be84a5c136dd1f8))
- Remove unnecessary newline in build workflow ([`9bfb03e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9bfb03e27d3239c67878f73a8944bfa39410058c))
- Address review findings R1-R4, R7 ([`2964cee`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2964ceeefe3751e2db6f6797f26c719f207774ed))

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`55287cb`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/55287cbb3b6f4d45a9b7a4a7e269bf2c890eade3))
- Update CHANGELOG.md and checksums [skip ci] ([`c950994`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c9509940a5078df5894173952b0b4a1aaf653c34))
- Update CHANGELOG.md and checksums [skip ci] ([`06474a0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/06474a041adfd49a5c4f1a74a4a6f3cc9cf5171f))
- Update CHANGELOG.md and checksums [skip ci] ([`e78dcf7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e78dcf73e38537d19076b339995fce0699080d72))
- Update CHANGELOG.md and checksums [skip ci] ([`5093767`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5093767eb0c6eb1b8370d974ac8b1cfa38b64d48))
- Update CHANGELOG.md and checksums [skip ci] ([`605b1d5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/605b1d5ee322788f77503bd2d45149e959d55646))
- Update CHANGELOG.md and checksums [skip ci] ([`9daa265`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9daa265a9559d115680fc6a674657fb90b2175ef))
- Update CHANGELOG.md and checksums [skip ci] ([`a102319`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a1023198489412a0ad2c4cb4d20f77ecc215e29d))
- Update CHANGELOG.md and checksums [skip ci] ([`a8f4f38`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a8f4f381a677235649467f5e2c98d0c0994c62e2))
- Update CHANGELOG.md and checksums [skip ci] ([`8eead7d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8eead7d5027fbe28f1230eacfd5cdd7ce738404f))
- Update CHANGELOG.md and checksums [skip ci] ([`a47b019`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a47b01983f413635a32e7b79fd56920fa53a7e84))
- Update CHANGELOG.md and checksums [skip ci] ([`7debfb7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7debfb75f52698488337e24c8bf85ce7fc5cae58))
- Update CHANGELOG.md and checksums [skip ci] ([`7d8dc7d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7d8dc7dbcb57d589ac8265e034df7c12077ffbb4))
- Update CHANGELOG.md and checksums [skip ci] ([`4361039`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4361039f510b7fa3a264b892adf34fd2a3c630ae))
- Update CHANGELOG.md and checksums [skip ci] ([`fbb736f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fbb736f224790b8f83ec4d89fb1c6217988e91e3))
- Update CHANGELOG.md and checksums [skip ci] ([`985d5d0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/985d5d0243ecb15a1f2a043e54f23172ad2ee58c))
- Update CHANGELOG.md and checksums [skip ci] ([`62d34d4`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/62d34d46b084b59cddbe450c9d8c291904227e13))
- Update README and architecture to clarify eviction logic and API interactions ([`fb528ea`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fb528ea67275120bc15efe800b7ae61d68578c45))

### Features

- Implement CRL long-polling with ETag validation ([`0408366`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0408366113b102f6cb266fe375647b8f8547a538))
- Added nginx sidecar docker file and image builds ([`0052cd7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0052cd7b09fba58183f460e895cb5261f6990084))
- Add and configure directory for sidecar scripts in nginx Dockerfile ([`8031f97`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8031f97226ca4ee54ea8645c8e017226bd8f6e69))
- Add TLS verification options for Wazuh API and improve eviction handling ([`90ca9cb`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/90ca9cbb3a76afb710534b9eaf7b2341a26c09aa))
- Complete nginx sidecar image and consolidate under .docker/ ([`f2df4b4`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f2df4b41ecc32117d99eb5948e2c626bbc55b31d))
- Add documentation for nginx sidecar image and its configuration ([`2ce36ae`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2ce36ae881da1204c8a558691ce41b00e0081245))
- Enable TLS verification by default and improve CRL handling logic ([`af89285`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/af89285e003cf06d4266c79d1b109bf021e476fa))
- Enhance Docker build workflows with vulnerability scanning and image signing ([`6570d7e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6570d7ef683866560e6b0722052eb9eea7fbca97))
- Address reviews from @stephane-segning ([`f4d878d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f4d878d55f6a19b79d208a6ad288ca5cdb515085))
- Enhance webhook and oauth2 configurations with dead-letter directory and TLS settings ([`468ae75`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/468ae75f643bd7efd4e28b8393fb45434ece30a8))

### Miscellaneous Tasks

- Add trailing newline to build workflow file ([`b156658`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b1566586a2d7dc4f6865ca015cdc0c0ad7a9143b))
- Update nginx directory permissions and create pid file for non-root execution ([`238d9c8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/238d9c85057917ad2406bd6052bb14644c549921))
- Reduce log level for CRL long-poll timeouts from warn to debug ([`d27e28c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d27e28c0d1e66fef6d319f039a7f83f55a740133))
- Update version to 0.4.4 across all relevant files ([`7f34fb8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7f34fb83a131a2a12eb3f22ffc9337552bf2a4b0))

### Refactor

- Remove AR dependency, fix CRL ETag TOCTOU, harden eviction pipeline ([`811d84b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/811d84b912d4861cbc04da6ce38101bfb5d5ce14))

## wazuh-cert-webhook-0.4.3 - 2026-05-22

[2c837ca](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2c837ca33d3f1366df47049f11059b07c7428f37)...[45d3fb7](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/45d3fb7f1d75890e3a455332241634800f35ed30)

## 0.4.3 - 2026-05-22

[6801930](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6801930a348eb6feb5355474e4cb198cfdd073ba)...[2c837ca](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2c837ca33d3f1366df47049f11059b07c7428f37)

### Bug Fixes

- Add OSSEC_CONF_PATH variable to uninstall script ([`d72e9a6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d72e9a6bfae559882f5674a7fcd9b893887b4758))

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`0583b5c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0583b5c45cde71b7c2a76762fb70fe23a1d596a2))
- Update CHANGELOG.md and checksums [skip ci] ([`22201af`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/22201af40b160e5d7743a0b4b61f801a7629ee8f))
- Update CHANGELOG.md and checksums [skip ci] ([`0abd406`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0abd4064878fc7f36a2c4ccbdcaed55f33f78451))
- Update CHANGELOG.md and checksums [skip ci] ([`5500be1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5500be105347c8fe06fbf6ed5ef42d43cac0cbf1))
- Update CHANGELOG.md and checksums [skip ci] ([`7719ec8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7719ec87471908e0633dd70219289274728bd392))
- Update CHANGELOG.md and checksums [skip ci] ([`b92f8fc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b92f8fc71eb9e22b75dc38d4c0646b75e71208f7))
- Update CHANGELOG.md and checksums [skip ci] ([`9f7cc3c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9f7cc3cf8fad581d87ce1cea31fa3211931ec4c3))
- Update CHANGELOG.md and checksums [skip ci] ([`d45ec28`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d45ec28b26adae9a13a6171e1bb28c618468898b))
- Update CHANGELOG.md and checksums [skip ci] ([`41d4096`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/41d4096e49f6644aed35de1173bc5594d0f51f48))
- Update CHANGELOG.md and checksums [skip ci] ([`975a08d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/975a08ddbac6a945c1b10a820aa8a5882155e197))
- Update CHANGELOG.md and checksums [skip ci] ([`2c837ca`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2c837ca33d3f1366df47049f11059b07c7428f37))

### Features

- Add default AR_BIN_DIR variable for active-response scripts ([`4052226`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/40522268c059f0c5f0f8e241bdf4a55e41f73482))
- Add AR_BIN_DIR variable and remove active-response script during uninstallation ([`b03a27e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b03a27e67f9cb9f8815733eabad68e059fd99bbd))
- Add AR_BIN_DIR variable and remove active-response script during uninstallation ([`69b5e7a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/69b5e7a0039c67d2df6414c56b0b392dbe3910d7))
- Support platform-specific active response commands by detecting agent OS and adding Windows/Unix configuration options ([`3681ccc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3681ccce9f44a4f86781edcffe8795ee65eab461))

### Miscellaneous Tasks

- Bump version to 0.4.3, add Windows AR command support, clean up constants, and optimize webhook ledger lookup. ([`b3455a1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b3455a1ecd23fbf0166c3f1c6d02a3e302fd0b1b))

### Refactor

- Replace PowerShell active-response script with CMD, update environment configuration, and remove unused constants. ([`afb6b3e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/afb6b3e9742dd78163d74e9facda35e71cf49c7b))

## 0.4.3-rc.3 - 2026-05-15

[fd690e5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fd690e5ec9ad4d92dde436ff02bfff3f2b9c735e)...[6801930](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6801930a348eb6feb5355474e4cb198cfdd073ba)

### Documentation

- Clarify spool-on-failure in revocation and ticket flows, fix dark mode rect ([`1fdcfec`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1fdcfec88768d4bee35f04a0f93b9aa32dc72155))
- Update CHANGELOG.md and checksums [skip ci] ([`643d65e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/643d65e7936300d3ae98787065f278b1198008ec))
- Update CHANGELOG.md and checksums [skip ci] ([`8303e10`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8303e10344e7922c794e30a5dadd5c897abce272))

### Features

- Add OS-specific AR scripts and install to active-response bin ([`e51ecfc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e51ecfc92fcc0ed39b4e98b6be220c4e0799a01b))
- Implement persistent spooling and retry logic for Wazuh active-response commands to handle offline agents during eviction ([`2a191be`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2a191be9ed8f93814f00b705b84f49e61ce6a3ca))
- Update WOPS version to 0.4.3-rc.3 and improve script URLs for checksum verification ([`6801930`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6801930a348eb6feb5355474e4cb198cfdd073ba))

## 0.4.2-rc.1 - 2026-05-12

[e26fdb5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e26fdb5ce33bd0495bd7e51d53ef7823ea5458bc)...[fd690e5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fd690e5ec9ad4d92dde436ff02bfff3f2b9c735e)

### Bug Fixes

- Correct OS check in install script ([`fb03a89`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fb03a89f97aa1cd65a6219745326f785d973d1ff))
- Add placeholder content to delete-cert script ([`df20186`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/df2018611b422b4384d784aa5538902dd5d4dd87))

### Documentation

- Update CHANGELOG.md and checksums [skip ci] ([`9eb6070`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9eb6070143ff63f728ffd63789807aa74a6c2f89))
- Update CHANGELOG.md and checksums [skip ci] ([`8b1735f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8b1735f3e031dc68c210e0d41cffeabceaab6f4f))
- Update CHANGELOG.md and checksums [skip ci] ([`0c7afcf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0c7afcf65fb278abcdf0c24a2932660998d67328))
- Update CHANGELOG.md and checksums [skip ci] ([`b7b5999`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b7b59990d7cb75d9f6fb9f0e9172aaae33f2f072))
- Update CHANGELOG.md and checksums [skip ci] ([`9873492`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9873492325b3189e4696a92611c74f6cb775e274))

### Features

- Added templates for delete cert scripts ([`39aae3b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/39aae3bdf166f9a7c111a9d17de9448ba17ba28a))
- Added templates for delete cert scripts ([`6e68eb1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6e68eb187b1eb882a47f1090861da2713179a768))

### Miscellaneous Tasks

- Enable helm chart publishing for version tags ([`58ed0c6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/58ed0c6e3145594675c80f110511605812d77f25))

## wazuh-cert-webhook-0.4.3-rc.2 - 2026-05-06

[16ffe45](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/16ffe4563cfd3f364d9cee7e2aa800249e116199)...[e26fdb5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e26fdb5ce33bd0495bd7e51d53ef7823ea5458bc)

### Documentation

- Update architecture to match current implementation ([`c94652b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c94652b53c9807779949d52a32eb32fe7b409b56))

### Miscellaneous Tasks

- Bump to 0.4.3-rc.2, remove pending revocation cancellation, update docs ([`e26fdb5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e26fdb5ce33bd0495bd7e51d53ef7823ea5458bc))

## wazuh-cert-webhook-0.4.3-rc.1 - 2026-05-05

[fb5e8e7](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fb5e8e747d8bff8092ab6b36cd9ecef128cba212)...[16ffe45](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/16ffe4563cfd3f364d9cee7e2aa800249e116199)

### Bug Fixes

- Corrected release trigger for tags ([`16ffe45`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/16ffe4563cfd3f364d9cee7e2aa800249e116199))

### Documentation

- Add architecture and getting-started documentation, and improve CLI versioning and error handling across components ([`d08da25`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d08da2579a708fbf31b55bc68dee0f7067433f91))
- Clarify manual browser interaction in OAuth2 architecture sequence diagram ([`2e55a51`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2e55a514237bc61477b3040c40eab5664fdf9759))
- Update Getting Started Guide file paths across project READMEs ([`858593f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/858593ff6410ba0e2edfc08d5e574abf1477420a))
- Updated roadmap and added goals to migrate OAuth flow to PKCE with localhost redirect ([`c88ef8e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c88ef8e56d12e47f7ff15cb67d87d98e8ff7dfd8))
- Improve getting-started guide ([`46e1d42`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/46e1d4218e270ef863cf3ad8a93b5645237ec744))

### Features

- Add step to generate and include binary and script checksums in release workflow ([`8ad9ee0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8ad9ee04ee6d2f7364a2ead238caee221eac0c01))
- Implement local callback server for automated OAuth2 flow with configurable timeout ([`7046e8d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7046e8d47f130556fcede213fcd323d53868f543))
- Introduce GitHub issue creation for user registration events and implement robust HTTP retry logic ([`9c5d176`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9c5d176e73faf3790415e901747dfd6d9f0af19f))
- Implement persistent spooling for GitHub ticket creation and update webhook handler to support retries ([`ffb10dc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ffb10dc1e364ad430b71324bb7426b937aaed878))
- Add overwrite flag, enforce single active cert, and expose audit/ledger APIs ([`8efbf4b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8efbf4b7a0a0fd5c72b273dc755462f9fe3e514e))
- Implement ledger auto-revocation CRL rebuilds and add new ledger query endpoints ([`8b8212d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8b8212d886e568539c715ba7c494ce189aa310cf))
- Implement Wazuh agent eviction pipeline and update documentation ([`b20c2c7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b20c2c791a37223c2c60e82fb6b4f3e3e58dbc73))
- Update helm publication trigger ([`c764f6d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c764f6d71657c859b03a3e9d2a39f0b5a5baebac))

### Miscellaneous Tasks

- Remove script checksums from release pull request description ([`117bceb`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/117bcebd4cb17f72a0dcec5cdb76d78e62f8ab19))
- Include checksums.sha256 in release workflow updates and pull requests ([`72d28d6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/72d28d6dc2db34be3ca733f75d146709e10eeddb))
- Iupdate project version to 0.4.3-rc.1 ([`cb758e6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cb758e60b50069850fa0b55b530e770c061b83fe))

### Styling

- Apply rustfmt and clippy to codebase for consistent formatting ([`b7c4996`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b7c4996f6d969e8a84bf29f18b860703c959f673))

### Testing

- Add unit tests for authentication, token validation, CSR generation, and key policy enforcement across multiple crates ([`1eae97a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1eae97a977f029c09ed416fac6893a8052e376ed))

## 0.4.2-rc.2 - 2026-04-15

[606f48c](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/606f48cbcc95995008f77c0094fb8391b7904f6b)...[fb5e8e7](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fb5e8e747d8bff8092ab6b36cd9ecef128cba212)

### Bug Fixes

- Corrected checksums for binaries ([`39265f2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/39265f2cef8a82a0522a084c1aa4b6fc566c1101))
- Corrected aarch64 darwin checksum ([`05ce12e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/05ce12e959fdd1733835bd48a8ad013c6b7f9303))
- Corrected utils.ps1 bootstrap verification ([`b66602d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b66602d2897b2e993de0bfebcf0365095d269ccb))
- Corrected cert-oauth2 repository references ([`80efcb6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/80efcb6184b5ba7bc1326788b613250100d6868a))
- Corrected sed function name in all scripts ([`9e589c2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9e589c28f33ba7c65225d86573ab5ac48a49d0b9))
- Updated url to checksum file for client binary in install scripts and add error message for absent checksums ([`b8708a9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b8708a9cddb9cd59ffd59cd55d5ddd0b63610310))
- Use $IsWindows for OS detection instead of PSEdition ([`161d41b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/161d41baed4bb781c1ccdc9ff3dba7b1f8433fe6))
- Corrected binary checksum url in install.ps1 ([`a55dc6b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a55dc6b75ee5f3f20252945a2ed7b09d0a6c2190))

### Features

- Added shared folder with common utilities ([`9c5d38b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9c5d38b754c7fc8e6f4402c6c849cd14fe7b7ba7))
- Feat(ci): add path constraints to linting ci ([`cd01f87`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cd01f87dd0a98df95313671579a2c153f361073d))

### Miscellaneous Tasks

- Update CHANGELOG.md ([`1b6a86c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1b6a86c6773c2caa83ec54e1e4dc402361ce8cf1))
- Add checksums.sha256 file for script integrity verification ([`1e17ef4`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1e17ef4e298d8ed9fcc3fb97aba7c21e8bfd50ee))
- Added workflow to lint and test scripts ([`df5a1da`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/df5a1da9b2feb7bd347bc7755b1e17e4d8c093cf))
- Update checksums.sha256 ([`716955e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/716955e7d7aa642476f2827e7ae7e2adb2f21508))
- Update checksums.sha256 ([`ba84f78`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ba84f78d9446496941c3db6fbb50eb62fc6453f2))
- Update checksums.sha256 ([`9258c7c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9258c7c0af72d9ea5719163b3c40ee8d98bc2032))
- Update checksums.sha256 ([`68153c1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/68153c1f1360dd8ca53f6e6c32fbb29e76400963))
- Update GitHub workflow for changelog and checksum automation ([`fb5e8e7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fb5e8e747d8bff8092ab6b36cd9ecef128cba212))

### Refactor

- Split installation and uninstallation scripts for Linux and macOS ([`d8e5c2c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d8e5c2c86cb43dd0ad7a73e44b628932a80706d4))
- Use printf for ANSI color codes in common.sh ([`c71eeeb`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c71eeebc10d654e7d81f1a5353b624f484cf0518))
- Change shebang from /bin/sh to /bin/bash in install and uninstall scripts; update color definitions in common.sh ([`b9750cc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b9750cc76107db463b501413e102c997590a3780))
- Change logging function to use printf for better formatting in common.sh ([`01b9f71`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/01b9f71156f61ec5b8158a81379fadae407e8059))
- Replace echo with printf in log function for improved formatting ([`bfc0357`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/bfc035733fd4cc24ec09e7ed6007d2faabc9af1f))
- Update ANSI color definitions to use $'...' syntax for better compatibility; fix log function formatting ([`61301d9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/61301d97f5ec6d137e0e1a380c95601d3cb7357b))
- Enhance logging functions and ANSI color definitions in install script ([`f9d41fc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f9d41fc2130be1f8d40c03d08005ea760addc227))
- Remove inline logging functions and ANSI color definitions; source common script instead ([`dc27fd2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/dc27fd292c22c090db665ee12565c21367c09c22))
- Change shebang from /bin/sh to /bin/bash for improved script compatibility ([`4d10f00`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4d10f0050e16cf27f40e8c411d48efcfa8744270))
- Enhance logging functions and remove dependency on common script ([`ca45036`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ca4503648ee8840f07d7a33a4337cbb00a400059))
- Consolidate logging functions and remove common script dependencies in install/uninstall scripts ([`4677584`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/467758465cd2be887ebe54a7c1afa43f97c092a8))
- Add OS checks in install/uninstall scripts for Linux and MacOS compatibility ([`c2f858f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c2f858fd3ff5914fbebcfbdea3774a6a68f6ae57))
- Use parameter expansion for OSSEC_CONF_PATH and BIN_DIR in install/uninstall scripts ([`613b0ce`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/613b0ce113afc35d1bc6a278da1c9cffc5d1f11f))
- Update OS checks and logging in installation and uninstallation scripts for Linux and macOS ([`f91365f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f91365f838f3c845f83559cc00aa10625368deaa))

## 0.4.2 - 2026-02-27

[5f8ce9a](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5f8ce9a4c27153ef037f643bab5060010c7a832b)...[606f48c](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/606f48cbcc95995008f77c0094fb8391b7904f6b)

### Miscellaneous Tasks

- Added release notes and changelog generation ([`606f48c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/606f48cbcc95995008f77c0094fb8391b7904f6b))

## wazuh-cert-webhook-0.4.2 - 2026-02-23

[1e5ef4b](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1e5ef4bfaf25e800e20e237e04d93cd9340a7f0a)...[5f8ce9a](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5f8ce9a4c27153ef037f643bab5060010c7a832b)

### Bug Fixes

- Handle browser launch correctly under sudo ([`90bddc1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/90bddc127a58ce9bba36311b3a6a05fd5791e8b8))
- Launch browser as desktop user with proper GUI env ([`569c3d3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/569c3d3464669247164faa53fea5549cd375a6ba))

### Features

- Add installation validation function to install.ps1 ([`a4ccf29`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a4ccf2999400a95a577a5d064b43a61a667d4c2a))

### Miscellaneous Tasks

- Upgrade WOPS_VERSION -> 0.4.1 ([`ce69977`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ce69977cea80ec1abe3fdecd052a2da8ef563955))
- Upgrade app version -> 0.4.2 ([`a32bee6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a32bee60f4e30120fcaa4f4d6b2e12f35b29440f))
- Update default WOPS version to 0.4.0 in install.ps1 ([`949eb56`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/949eb56ab5c3339cc1b4f8a443f38061a3a258b7))

## 0.4.1 - 2026-02-20

[19d4bdd](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/19d4bddd2b2d28097794ac3efd58db3451d8c5f1)...[1e5ef4b](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1e5ef4bfaf25e800e20e237e04d93cd9340a7f0a)

### Bug Fixes

- Handle browser launch correctly under sudo (#130) ([`1e5ef4b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1e5ef4bfaf25e800e20e237e04d93cd9340a7f0a))

## wazuh-cert-webhook-0.4.0 - 2025-11-27

[efb8a61](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/efb8a6134ca5f700dc5d3df15b39d9f011eda9a0)...[19d4bdd](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/19d4bddd2b2d28097794ac3efd58db3451d8c5f1)

## 0.4.0 - 2025-11-27

[7a40e71](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7a40e716057f9b3310b24bce4a9d642347f0840c)...[efb8a61](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/efb8a6134ca5f700dc5d3df15b39d9f011eda9a0)

### Bug Fixes

- Update open_in_browser function for Windows to use rundll32 to avoid parsing issues ([`43cee46`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/43cee462a83721eb59765dac0ffa5e7d514105b9))

### Miscellaneous Tasks

- Upgrade WOPS_VERSION -> 0.4.0 ([`efb8a61`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/efb8a6134ca5f700dc5d3df15b39d9f011eda9a0))

## wazuh-cert-webhook-0.3.0 - 2025-11-16

[fc05634](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fc05634eda78b6126dcb1864d69d6731bc266b2d)...[7a40e71](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7a40e716057f9b3310b24bce4a9d642347f0840c)

### Miscellaneous Tasks

- Version upgrade => 0.3.0 ([`7a40e71`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7a40e716057f9b3310b24bce4a9d642347f0840c))

## 0.2.23-rc.5 - 2025-11-16

[5131ce2](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5131ce260b8463198eeee77f8ece82ba9df7c0bb)...[fc05634](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fc05634eda78b6126dcb1864d69d6731bc266b2d)

### Miscellaneous Tasks

- Version upgrade ([`fc05634`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fc05634eda78b6126dcb1864d69d6731bc266b2d))

## 0.2.23-rc.4 - 2025-11-16

[6ab2efd](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6ab2efd1b9e0e67787e0ab14922a4f4b11221993)...[5131ce2](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5131ce260b8463198eeee77f8ece82ba9df7c0bb)

### Bug Fixes

- Cert gen ([`5131ce2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5131ce260b8463198eeee77f8ece82ba9df7c0bb))

## 0.2.23-rc.3 - 2025-11-15

[74062f7](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/74062f7e3622e2671d5568ced6f2b41aa6f2a6c3)...[6ab2efd](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6ab2efd1b9e0e67787e0ab14922a4f4b11221993)

### Miscellaneous Tasks

- Dockerfile uograded to use musl ([`b9c2374`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b9c237486a38930dba78812fad926637d2623c40))
- Dockerfile multi-arch support ([`bc258ae`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/bc258ae4b8284948b155cd639223003cbd524c22))
- Port config ([`4cc0013`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4cc0013086b9ee0281ac21234ba6d484fb64c70c))
- Version upgrade ([`1561121`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/15611217bf46bcd226aed3ec3d36403f30e5d975))
- Format ([`49c4382`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/49c4382eb0a33767a84d6fbae654921cc10fbae0))
- Format ([`6ab2efd`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6ab2efd1b9e0e67787e0ab14922a4f4b11221993))

## 0.2.23-rc.2 - 2025-11-15

[1bcce7b](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1bcce7b3158113b0a74d5d8637bf72cc519d0f21)...[74062f7](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/74062f7e3622e2671d5568ced6f2b41aa6f2a6c3)

### Miscellaneous Tasks

- Openssl vendored ([`63244e9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/63244e98018af0195d7e688095eaed90b3c033a4))
- Openssl vendored ([`98a353e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/98a353e0203212f46d6bf244822af033595f86e8))
- Openssl vendored ([`13e99f0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/13e99f053f561c4b67938b9a060d889a70364331))
- Openssl vendored ([`02bb220`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/02bb220caf9a640dbb6a7ddfab650dbb8b7f61f5))
- Openssl vendored ([`3d6ce38`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3d6ce388a329f9f03667fb41b5841446359291fa))
- Openssl vendored ([`eba2a09`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/eba2a099a903dcf7046a20b25db3b1999c95cdf0))
- Openssl vendored ([`d5ead56`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d5ead5670a3a3bd4fdd13eeff19977adbd9c89ad))
- Openssl vendored ([`0527ff0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0527ff0c3040ae68f363dd46742b1be050e49758))
- Openssl vendored ([`319c7ca`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/319c7ca31a2a33a2d216b303d0edf772b0c49382))
- Openssl vendored ([`25a12e8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/25a12e861eebeb1b5da1190d539252bb0712157c))
- Openssl vendored ([`4053a63`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4053a63eb7a60e3dfee4f60bf892187c03a57622))
- Openssl vendored ([`3d11f7d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3d11f7d8c07160409e591dcbbe8239cceef68986))
- Openssl vendored ([`915b415`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/915b415ee269569d774ece15d98d01306a8f4124))
- Openssl vendored ([`ffd1aeb`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ffd1aeb6e882a5e7866df9f700538256610605d3))
- Openssl vendored ([`c8fb05b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c8fb05bed50a81a13b0791c54e505d150dd7f7fb))
- Openssl vendored ([`145b3d1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/145b3d10a1df5a92bbfd53fa3c8cdab9f6213d45))
- Version upgrade ([`74062f7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/74062f7e3622e2671d5568ced6f2b41aa6f2a6c3))

## 0.2.23-rc.1 - 2025-11-13

[0027b43](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0027b431802240ba77b1e5afb02c731f817c1486)...[1bcce7b](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1bcce7b3158113b0a74d5d8637bf72cc519d0f21)

### Miscellaneous Tasks

- Version upgrade ([`1bcce7b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1bcce7b3158113b0a74d5d8637bf72cc519d0f21))

## wazuh-cert-webhook-0.2.27 - 2025-11-13

[96d33d9](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/96d33d9e56b4b07f9e0b982fd642507e0cbbf1b9)...[0027b43](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0027b431802240ba77b1e5afb02c731f817c1486)

### Miscellaneous Tasks

- Version upgrade ([`0027b43`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0027b431802240ba77b1e5afb02c731f817c1486))

## wazuh-cert-webhook-0.2.26 - 2025-11-13

[a90ee1c](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a90ee1c358816e8fb11ea26b3895caebc21d4c83)...[96d33d9](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/96d33d9e56b4b07f9e0b982fd642507e0cbbf1b9)

### Miscellaneous Tasks

- Version upgrade ([`96d33d9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/96d33d9e56b4b07f9e0b982fd642507e0cbbf1b9))

## wazuh-cert-server-0.2.25 - 2025-11-13

[b9a5b31](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b9a5b311421a5053d5d77e51363575447b10174f)...[a90ee1c](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a90ee1c358816e8fb11ea26b3895caebc21d4c83)

### Miscellaneous Tasks

- Version upgrade ([`a90ee1c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a90ee1c358816e8fb11ea26b3895caebc21d4c83))

## wazuh-cert-webhook-0.2.25 - 2025-11-13

[750a0d3](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/750a0d3e87d524db040eb844c7e3bcd132c8ecd5)...[b9a5b31](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b9a5b311421a5053d5d77e51363575447b10174f)

### Miscellaneous Tasks

- Version upgrade ([`b9a5b31`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b9a5b311421a5053d5d77e51363575447b10174f))

## wazuh-cert-webhook-0.2.24 - 2025-11-13

[cda4ad5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cda4ad514597986371059347db43b66b36477a06)...[750a0d3](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/750a0d3e87d524db040eb844c7e3bcd132c8ecd5)

### Miscellaneous Tasks

- Version upgrade ([`750a0d3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/750a0d3e87d524db040eb844c7e3bcd132c8ecd5))

## wazuh-cert-server-0.2.24 - 2025-11-13

[9c83dd5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9c83dd547471cd8d5c442db6c2228b10f6d377ee)...[cda4ad5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cda4ad514597986371059347db43b66b36477a06)

### Miscellaneous Tasks

- Version upgrade ([`cda4ad5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cda4ad514597986371059347db43b66b36477a06))

## wazuh-cert-webhook-0.2.23 - 2025-11-13

[9cbeef5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9cbeef5a4e70912b973887bc23ad988f7efbd7a2)...[9c83dd5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9c83dd547471cd8d5c442db6c2228b10f6d377ee)

### Miscellaneous Tasks

- Version upgrade ([`9c83dd5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9c83dd547471cd8d5c442db6c2228b10f6d377ee))

## wazuh-cert-webhook-0.2.22 - 2025-11-13

[09e5872](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/09e5872556a4c8adec750eecdcca640036da9f69)...[9cbeef5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9cbeef5a4e70912b973887bc23ad988f7efbd7a2)

### Miscellaneous Tasks

- Version upgrade ([`9cbeef5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9cbeef5a4e70912b973887bc23ad988f7efbd7a2))

## wazuh-cert-server-0.2.22 - 2025-11-13

[909f44f](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/909f44f02d94f1c3c0926846a3f2a2826be60706)...[09e5872](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/09e5872556a4c8adec750eecdcca640036da9f69)

### Features

- Jwt prefered username (#81) ([`09e5872`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/09e5872556a4c8adec750eecdcca640036da9f69)), Co-authored-by:t-desmond <desmondtardzenyuy@gmail.com>

## 0.2.22-rc.1 - 2025-10-07

[375eda5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/375eda5352719d331b66ab45d9f5572059dfe1ee)...[909f44f](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/909f44f02d94f1c3c0926846a3f2a2826be60706)

### Bug Fixes

- Remove icacls executable does not need to be assigned exe permissions ([`1405c10`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1405c10bb16903321738b43bd35c66f86bfb2422))
- Add executable permissions to cert-oauth2.exe for windows of all languages ([`084599c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/084599cc00832d791eeca98d061e6ffb4f547103))

## wazuh-cert-webhook-0.2.21 - 2025-09-08

[b5f3e73](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b5f3e7321ebb5bcef95726ffba0e9dbaf6fe30db)...[375eda5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/375eda5352719d331b66ab45d9f5572059dfe1ee)

### Miscellaneous Tasks

- Csv s3 backup ([`09b636b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/09b636b316bf2f2df4e45caa220e851c0cb5f9e5))
- Version upgrade ([`14e2117`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/14e2117101ef082f978d740a38c33384edce2547))
- Version upgrade ([`375eda5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/375eda5352719d331b66ab45d9f5572059dfe1ee))

## 0.2.20-rc.3 - 2025-09-08

[68ee741](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/68ee7413febfb81fdeecac1242824107c510f5f7)...[b5f3e73](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b5f3e7321ebb5bcef95726ffba0e9dbaf6fe30db)

### Bug Fixes

- Build.yml removed manual sbom ([`b5f3e73`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b5f3e7321ebb5bcef95726ffba0e9dbaf6fe30db))

### Miscellaneous Tasks

- Version upgrade (#33) ([`2033863`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/20338636f5a50d530e9fdb09eb101ed6269c4061))
- Removed optional sbom from build ci (#34) ([`1c1ef00`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1c1ef005b1789bdd4ee47d0b1f1768b69a5e01b6))

## wazuh-cert-webhook-0.2.20 - 2025-09-07

[397e412](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/397e4120cf847885be48459c7a69c6162732c742)...[67484c5](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/67484c5e2370de047078f2ce42a4e28bb1e27c94)

### Features

- CRL helm charts and Upgrade Code structure (#23) ([`67484c5`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/67484c5e2370de047078f2ce42a4e28bb1e27c94))

## 0.2.19 - 2025-06-04

[e62144a](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e62144a2da80234768ffc130d093c7a2d56c2702)...[397e412](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/397e4120cf847885be48459c7a69c6162732c742)

### Miscellaneous Tasks

- Release version 0.2.18 ([`397e412`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/397e4120cf847885be48459c7a69c6162732c742))

## 0.2.18 - 2025-05-26

[2523b0e](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2523b0ed7b47d209565c370074bb9b34aecea892)...[e62144a](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e62144a2da80234768ffc130d093c7a2d56c2702)

### Bug Fixes

- Add restart_agent and stop_agent services to fix set_name issue on windows ([`b2a4f30`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b2a4f30329fbfa77b894fb199370be23045c4db2))
- Update wazuh-cert-oauth2-client version to 0.2.18 and remove unused restart_agent import ([`cd52bee`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cd52bee6baeeb01303f197369877818fea14bb4d))
- Update wazuh-cert-oauth2-client version to 0.2.18 and remove unused restart_agent import ([`539d4b0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/539d4b08d9e0016ff77afeed70193ffe97101c2b))
- Update restart_agent and stop_agent to use powershell commands for Windows ([`ac14caf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ac14caf10bd8de808997a13d4cd92d38f2575cd9))
- Add success message after agent enrollment completion ([`f8c7179`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f8c7179f75bf180678a3bbbf513474b578c8c788))
- Update default WOPS version to 0.2.18 in install scripts ([`192a150`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/192a150debd3321aacf77e33d2140980bb5c4f94))
- Add logging for agent name update confirmation ([`6107eba`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6107ebaedc285655c24c7ab65c37418f342a6bd8))

## 0.2.17 - 2025-02-19

[f9bda04](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f9bda049563b96e4f0633789a50f2a3e6102ee03)...[2523b0e](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2523b0ed7b47d209565c370074bb9b34aecea892)

### Bug Fixes

- Remove update agent_name functionality ([`b17db81`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b17db81e0360a68116eb1d82a820ff79dce9aa29))
- Add agentName as placeholder in enrollment block ([`5e9147a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5e9147a85eddad365f88e838a636de5ed86a76eb))
- Set omit xml declaration to true ([`c9d9004`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c9d9004045eb1676434a7b04bda507e2d90fbd42))
- Change Logging Method to match other scripts ([`0fca750`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0fca75006e6c6c9545039c9613ea8fbd9591a5d2))
- Bin url and removed unecessary variables ([`f2ca906`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f2ca9069bcc5554e7b16932f54081da004d36830))
- Bin url ([`b8f7691`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b8f7691c258a791a29e44a0b2739b15b240d0435))

### Miscellaneous Tasks

- Add placeholder agent name ([`cbc4521`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cbc4521efd40d04fac2a63d674e5c60bc0e159c1))

## 0.2.16 - 2025-02-11

[033e8fc](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/033e8fc7e2b350fbbd46cffb7bea762d75a1b667)...[f9bda04](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f9bda049563b96e4f0633789a50f2a3e6102ee03)

### Miscellaneous Tasks

- Version upgrade -> 0.2.16 ([`e233767`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e2337673b4243607756a32351bc4ce86f36f3847))
- Better CI ([`f9bda04`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f9bda049563b96e4f0633789a50f2a3e6102ee03))

## 0.2.15 - 2025-02-11

[6d4a155](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6d4a155286520a4d80390c438b90b675cfaf9857)...[033e8fc](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/033e8fc7e2b350fbbd46cffb7bea762d75a1b667)

### Bug Fixes

- Enrollment block is not added in correct position ([`8faab5a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8faab5a6c23bd0ba8a026f5b930de636bdea878b))

### Features

- Optimized docker file (#8) ([`8248ee8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8248ee8f7360560e51d2b5815ed5722520374138))

### Miscellaneous Tasks

- DEFAULT_WOPS_VERSION -> 0.2.12 ([`2a38f78`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2a38f78c0018fbddcc078338d8833acf7c7d7843))
- Correct ossec config path ([`b186c53`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/b186c53ffae726cbe349ad6a418840d938a4f40c))
- Add enrollment block after server block ([`62759af`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/62759af011bc8062d4e2d4dde8ff29483b765f3e))
- Version upgrade ([`033e8fc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/033e8fc7e2b350fbbd46cffb7bea762d75a1b667))

## 0.2.13 - 2025-01-17

[8afeadf](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8afeadffeceb441c5552da6dc14445937996b5f6)...[6d4a155](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6d4a155286520a4d80390c438b90b675cfaf9857)

### Bug Fixes

- Use gsed to rename agent in macos ([`1f08ebf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1f08ebff8c67c85a2309d7e2b96e1253555d12b7))

### Miscellaneous Tasks

- WOPS_VERSION -> 0.2.13 ([`c87d670`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c87d670c155ad8048a2e1a592a9c2c13e5d029a3))
- Client-version -> 0.2.13 ([`6d4a155`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6d4a155286520a4d80390c438b90b675cfaf9857))

### Testing

- Update env variables ([`96ee04a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/96ee04a4ca6598cf9d5b0f29c2a64fd0cf0e56e4))

### Debug

- Add debugging line in set_name function ([`5d18e2a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5d18e2a5df4318bc07db4c5ffe0fe88d81ecd7e7))

## 0.2.12 - 2025-01-17

[85eb7f0](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/85eb7f05a810fd09e26ef8a4151395592e83e1c8)...[8afeadf](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8afeadffeceb441c5552da6dc14445937996b5f6)

### Bug Fixes

- Add maybe_sudo infront of file checks ([`00d12d6`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/00d12d68dcf781f4f586c6afe23daa432a24afd2))
- Add maybe_sudo infront of file checks ([`6b3491b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6b3491b9e2f0ddd462482b00c6582ccde9445092))
- Add maybe_sudo where needed and add sed_alternative in uninstall script ([`59fe944`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/59fe944ad9ab0ed33d932d80024c65e1470dfd15))
- Add sed_alternative in uninstall script ([`83f8d45`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/83f8d45ae757cd457d636c76815a5c52b91c92c2))
- Remove maybe_sudo where needed ([`360b4c0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/360b4c08b80451d9a62c4d125e23504a5be2b56d))
- Remove maybe_sudo where needed ([`c33edaf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c33edaf728df7f6e3129d9a070edb3f5ddd3eebb))
- Error handling if binary already exists. File is replaced by new installation ([`3f91176`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3f9117619ae1c6f0f1e905b20c93f4fb6aaa4766))
- Simplify and improve certificate configuration ([`2c7e0d8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2c7e0d815cd52d731e1e171b0ad5c79489ede898))
- Update windows path to ossec.conf to not be in etc folder ([`cfa2d1b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cfa2d1b8d7258f508a2388c7f201cba9fa93d2f0))
- Syntax error line 32 expected ; but found path_buf ([`180bfad`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/180bfad243d4d3eb17c87f05ed43ee0eec9b3795))
- Remove whitespace between cfg! and ( on line 27 ([`0cca62a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0cca62a7abd086652f7280d7650843e6a3d6b6ea))
- Remove semi-colon from line 30 and line 28 & some syntax formatting ([`dd62b61`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/dd62b617c34ae284e2d680437b504ae9215dfa89))
- Agent_name is added in 1 line rather than 2 lines ([`4430b66`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4430b66b897eb8cac19392c8e8d9bb5111a19516))
- Using powershell as command instead of sed ([`8afeadf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8afeadffeceb441c5552da6dc14445937996b5f6))

### Enhance

- Added colours to message printing function ([`73b0de2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/73b0de2328e1cb2bb3542bb491e4b28587f94494))

### Features

- Add uninstall script ([`5b258f7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5b258f775dd138c2a5cbd3f2bc826518914d7411))
- Add installation validation steps ([`153eeed`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/153eeeddf4911643a30b64f1aa1ca901a5a2d26f))
- Update sed command to work for windows os ([`fb65a5e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fb65a5ed2f34c1b9552665e882a732c36e810d06))
- Add functionality to sed edit agent_name for windows ([`2b84c08`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2b84c08c6d0eb077decb1243fd99434820b4d96a))

### Miscellaneous Tasks

- Update default WOPS_VERSION to 0.2.11 ([`1e6f769`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1e6f7693c7a403dbc4a737c3b1a512c1ee5fa71e))

## 0.2.11 - 2024-12-17

[29d33d0](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/29d33d0b213f8b9adc6decf21a0b105159f78052)...[85eb7f0](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/85eb7f05a810fd09e26ef8a4151395592e83e1c8)

### Features

- Version upgrade ([`85eb7f0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/85eb7f05a810fd09e26ef8a4151395592e83e1c8))

## 0.2.10 - 2024-12-17

[25b3e72](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/25b3e72f43bf99b1dc42a061f0c00dd6abd0d911)...[29d33d0](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/29d33d0b213f8b9adc6decf21a0b105159f78052)

### Bug Fixes

- Use different sed command depending on OS ([`366aa3d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/366aa3d7ad4abcd8258b21efce0f467c4a6fa53f))

### Features

- Fix sed -> sed_alternative ([`29d33d0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/29d33d0b213f8b9adc6decf21a0b105159f78052))

## 0.2.9 - 2024-12-03

[2737cde](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2737cde5f0c5f1ae30cb129bc7ccc5ffda4f5c50)...[25b3e72](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/25b3e72f43bf99b1dc42a061f0c00dd6abd0d911)

### Features

- Fix name with special char ([`25b3e72`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/25b3e72f43bf99b1dc42a061f0c00dd6abd0d911))

## 0.2.8 - 2024-10-22

[e37849e](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e37849e10ee933d0f6c427de06370f5037948fd7)...[2737cde](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2737cde5f0c5f1ae30cb129bc7ccc5ffda4f5c50)

### Features

- Windows installation path ([`866c18b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/866c18b9580097b189b2be95322e81260ebe4534))
- Windows path for certs ([`2737cde`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2737cde5f0c5f1ae30cb129bc7ccc5ffda4f5c50))

### Miscellaneous Tasks

- Update ossec conf path to be multiplatform ([`7c9dc13`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7c9dc13ff273bc8808f99968e7b860b3af2c3870))

## 0.2.6 - 2024-10-11

[c731411](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c7314117cdc8dd3cbf2956bd8ab572eda7c6312f)...[e37849e](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e37849e10ee933d0f6c427de06370f5037948fd7)

### Bug Fixes

- Linux deps ([`17c5367`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/17c5367ab3298dffc744f902d559271b028fdfe1))
- Linux deps ([`f4b9a82`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f4b9a829d1e5bd20247d050cb0d0e2cdcb48efac))
- Linux deps ([`e37849e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e37849e10ee933d0f6c427de06370f5037948fd7))

### Documentation

- Added more descriptive comments ([`627081d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/627081d7ee311b8fb5dd75dc1c1bcdca722af36c))

### Miscellaneous Tasks

- Configure agent certificates in ossec.conf ([`524c576`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/524c576405f8fff35debd9cf3e293fe7d5a62c83))
- Configure agent certificates in ossec.conf ([`3dfbbb4`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3dfbbb46259365d41dbb3e11f556a2332b6c2387))
- Configure agent certificates in ossec.conf ([`392345c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/392345cb22ecd2243bdeb8f296b7484ead70c4ce))
- Update WOPS version to 0.2.5 and handle download fallback ([`5b30347`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5b30347285667a735068560312abcbba2340aad7))
- Efs config; v0.2.5 ([`868b210`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/868b210d035bae7bb44594b9e39ae8cfc7512143))
- Certificates config ([`4fd1b53`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4fd1b53a8d807c6f495b1fe5d4973ff2446c40de))
- Certificates config ([`e842743`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e842743f22404e813b7697a9e977aa88c18a30bb))
- Updated set_name to use smaller names; version upgrade till 0.2.6; ([`42e7ed1`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/42e7ed1ab9247d47c1cc53de8c363936ca267d80))

## 0.2.4 - 2024-10-04

[75299d2](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/75299d24a6cc6e4c24afd2793867f9597cc302f5)...[c731411](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c7314117cdc8dd3cbf2956bd8ab572eda7c6312f)

### Miscellaneous Tasks

- Efs config; v0.2.4 ([`16ce0e8`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/16ce0e81206d04d6a19c862d03e7dc3c66e0c5b9))
- Efs config; v0.2.4 ([`c731411`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/c7314117cdc8dd3cbf2956bd8ab572eda7c6312f))

## 0.2.3 - 2024-10-04

[ce5a430](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ce5a430adbcdf08f9d57f5bf1e6f16df532ac805)...[75299d2](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/75299d24a6cc6e4c24afd2793867f9597cc302f5)

### Miscellaneous Tasks

- Removed unused tests ([`04b8851`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/04b88516a0b3dff3aa97d250299b8a23b77fa2b1))
- Agent_name added; version upgrade to 0.2.3 ([`75299d2`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/75299d24a6cc6e4c24afd2793867f9597cc302f5))

## 0.2.2 - 2024-10-01

[4d0d70e](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4d0d70eaa198b800ead0f1a80c488cf77dcf9e97)...[ce5a430](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ce5a430adbcdf08f9d57f5bf1e6f16df532ac805)

### Bug Fixes

- Permission in script ([`e7e5d92`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e7e5d92570de77a3439a5fb71d298cd599b4bcf2))
- Make source shell universal ([`100f3b7`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/100f3b74afb6eea31cd68f9c649b1e38502ebdab))
- Solve sed command call ([`41e786b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/41e786b7b2596488eeaea3d23b1023f1a1ed06a7))

### Miscellaneous Tasks

- Config ([`01fa2da`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/01fa2da7ed1aca18bd6076c492cdea8c594c9ce8))
- Config ([`96d43ea`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/96d43ea8d7a8aa75c1851e12e2ea0d524a7b7c75))
- Improve certs configuration ([`8252866`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/8252866ddd4aec773168307fb1b84f713310303b))
- Used sed_alternative ([`e8a8cb0`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/e8a8cb071ce69df5267a252a9a7588b719f99d16))
- Default values for MacOS; version upgrade to 0.2.2 ([`ce5a430`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/ce5a430adbcdf08f9d57f5bf1e6f16df532ac805))

### Refactor

- Improve script ([`50e223c`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/50e223c6cc9ac36ff46645b6371ade8062a897ee))

### Bump

- Updated version for consistency ([`d08f828`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d08f82827370173f2beb929a6c23f34a45da93d1))

## 0.2.1 - 2024-09-12

[4872171](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4872171f6505d96f9f18dbcc0c97e2189a4d00ff)...[4d0d70e](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4d0d70eaa198b800ead0f1a80c488cf77dcf9e97)

### Miscellaneous Tasks

- Updated windows script ([`4d0d70e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4d0d70eaa198b800ead0f1a80c488cf77dcf9e97))

## 0.2.0 - 2024-09-12

[cb80194](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cb80194265434c8bcfd6aac3c6a82cd9b1480092)...[4872171](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4872171f6505d96f9f18dbcc0c97e2189a4d00ff)

### Bug Fixes

- Ci docker non-interactive ([`01cf38e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/01cf38e71298ebc34bc27d57babc581e5d6d8ff1))

### Features

- Added ossec.conf update ([`6ac0717`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/6ac0717a33c96eca9675e4d192ccfcc144735955))
- Tests written using bats ([`16b5a33`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/16b5a339bc080a7b6460548921a33233512f5260))

### Miscellaneous Tasks

- Typo changes ([`0501e73`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/0501e73d3be4003d0a7344438f7df7ec9234c769))
- More colors to the bash script ([`f97296e`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f97296eac41dd0fb09789f9387254458f8a7be55))
- Updated keycloak issuer to wazuh's keycloak ([`4872171`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4872171f6505d96f9f18dbcc0c97e2189a4d00ff))

## 0.1.7 - 2024-08-15

[cb6cc5d](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cb6cc5d66f9fe712f1bb63b35de21e986f50bdf3)...[cb80194](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cb80194265434c8bcfd6aac3c6a82cd9b1480092)

### Bug Fixes

- Test-script scripts ([`4ee7cd3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/4ee7cd3db793ae0cf8a4580d84843429a89c4cc4))
- Added buildx ([`f38861d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/f38861de8912a4d07493f92fd417882aea45d94e))
- Script date arg ([`a8f6542`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a8f65421a4c606a5e92372d832e9fcf2c789f636))

### Miscellaneous Tasks

- Added curl to images ([`94f11e3`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/94f11e3979131c0a3981f04012b7b22a6035457d))

### Testing

- Fix script docker test cases ([`83ccdc9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/83ccdc9f48475606105ae10121e13154bd65dcff))
- Fix script docker test cases ([`cb80194`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cb80194265434c8bcfd6aac3c6a82cd9b1480092))

## 0.1.7 - 2024-08-15

[1cf24cf](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1cf24cf698b151950ca4d985f9109ba580fc6008)...[cb6cc5d](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cb6cc5d66f9fe712f1bb63b35de21e986f50bdf3)

### Miscellaneous Tasks

- V0.1.7 ([`cb6cc5d`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cb6cc5d66f9fe712f1bb63b35de21e986f50bdf3))

## 0.1.6 - 2024-08-15

[66b3e15](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/66b3e15bf5f8e34c79a7b9ccdce990683a4275e4)...[1cf24cf](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1cf24cf698b151950ca4d985f9109ba580fc6008)

### Miscellaneous Tasks

- Helm chart ingress fix ([`d973077`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d973077ebe576a2f0be90456917b22d138d20e27))
- Helm chart ingress fix ([`d9d5dbc`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d9d5dbc1fdde5586f9a356fdc4eb382adb7c1ded))
- Helm chart sa fix ([`794455a`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/794455ad1ca47324e082624e8867d466453a848e))
- Helm chart image fix ([`a96fa89`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/a96fa8941c5b665afd01831741020bd075d1ffc5))
- Rocket config address ([`eacfe11`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/eacfe110af665488c0b5833746ac6c0bd2ac7089))
- Rocket re-config address ([`765504b`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/765504b68a65af537ceb7a8c257c8bc18011c9a0))
- Scripts updated for non-interactive bash ([`7d44f4f`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7d44f4f5702402f1e7974ad4e9d6ad94907f199d))
- Updated README.md ([`fd499d9`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/fd499d9ab727d41e4f22719aa03415373402a8ca))
- Structure changes ([`bdb22f4`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/bdb22f424fdda423b5ebcc162042957a31a62c80))
- V0.1.6 ([`1cf24cf`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/1cf24cf698b151950ca4d985f9109ba580fc6008))

## 0.1.5 - 2024-08-13

[2438d15](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2438d1599d1734c0397526bb25de14c9b35cf633)...[66b3e15](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/66b3e15bf5f8e34c79a7b9ccdce990683a4275e4)

### Bug Fixes

- Openssl ([`66b3e15`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/66b3e15bf5f8e34c79a7b9ccdce990683a4275e4))

### Miscellaneous Tasks

- Helm charts version update ([`cf5beef`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cf5beef75e99dd3c9a3e09c40b98cbd1e6370f1f))
- Update script versions ([`cc61760`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cc617609fc2a0cf85c6eddac8040364b46d94ce8))

## 0.1.4 - 2024-08-13

[2c23933](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2c23933288ca4d275cc9bb0aa8bd4c8546316285)...[2438d15](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2438d1599d1734c0397526bb25de14c9b35cf633)

### Miscellaneous Tasks

- First ready script, tested ([`3c42742`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/3c427429f27444fe505a4cb777edaf9de003cdc5))
- Helm charts ([`2438d15`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2438d1599d1734c0397526bb25de14c9b35cf633))

## 0.1.3 - 2024-08-13

[9538a91](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9538a913d346ff69cac8d1131affaf9666b80561)...[2c23933](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2c23933288ca4d275cc9bb0aa8bd4c8546316285)

### Miscellaneous Tasks

- First ready script, tested ([`2c23933`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/2c23933288ca4d275cc9bb0aa8bd4c8546316285))

## 0.1.2 - 2024-08-13

[5d9a9cd](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5d9a9cd267b5ac7bbe4d74bc442ef7d1987b7e6e)...[9538a91](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9538a913d346ff69cac8d1131affaf9666b80561)

### Miscellaneous Tasks

- First ready script, tested ([`9538a91`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/9538a913d346ff69cac8d1131affaf9666b80561))

## 0.1.1 - 2024-08-13

### Miscellaneous Tasks

- Initial commit ([`7bf0572`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/7bf05724182772389c56a288fe13de608c9fb99c))
- Setup github action ([`67e5e21`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/67e5e218543684cce52f79478109a21b9c2c3c3a))
- Setup helm chart ([`30aa000`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/30aa0004b6beb77b3bdf7847de53258411b3894d))
- Readme ([`d99d482`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/d99d48284e1035fa2d498481bbdd8a36ffb8e078))
- Project structure ([`46b3c78`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/46b3c780d2761553b469b547ee23b96c6c6281c2))
- Client ([`7507539`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/75075399cd6117270832e9c1eadc3fe431767bc0))
- First ready version ([`cdc7771`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/cdc7771b3c1230bf67902cbcf740b3496f161084))
- First ready script ([`5d9a9cd`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/5d9a9cd267b5ac7bbe4d74bc442ef7d1987b7e6e))

### Typo

- Changed title of workflow ([`0599873`](https://github.com/ADORSYS-GIS/wazuh-cert-oauth2/commit/059987304899bb5c95e6ac7005b66f19c14405ba))

<!-- generated by git-cliff -->
