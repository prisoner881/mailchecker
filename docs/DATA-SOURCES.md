# Bundled data sources

Data files shipped in `src/mailchecker/data/` and where they come from. When a file is updated, update its entry here.

| File | Contents | Source |
|---|---|---|
| `dkim_selectors.txt` | Common DKIM selectors, roughly ordered by prevalence; one per line, `#` for comments. Service-specific selectors live in `providers.py`. | Compiled for mailchecker. |
| `svg_tiny_ps.rng` | RELAX NG schema for SVG Tiny Portable/Secure, the BIMI logo profile. | Converted with `rnc2rng` from the compact schema published by the BIMI Group: https://bimigroup.org/resources/SVG_PS-latest.rnc.txt (retrieved 2026-11-28). The same schema is part of the IETF draft draft-svg-tiny-ps-abrotman. |
| `bimi_roots.pem` | Root certificates of the Mark Verifying Authorities, used to validate BIMI mark certificate chains. | Listed by the BIMI Group at https://bimigroup.org/vmc-issuers/ (retrieved 2026-11-28). Each certificate in the file is preceded by its source URL and SHA-256 fingerprint. |

The public suffix list used for organizational domains is not bundled by mailchecker: it comes with the `tldextract` package (a snapshot, no download at run time).
