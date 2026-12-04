# Changelog

## 0.1.0 (unreleased)

First release, in npm and PyPI packages that share one rule file and one set of test cases and give identical results.

- Hidden content: CSS-hidden, white, tiny, off-screen and clipped HTML (inline styles, utility classes and simple `<style>` rules), comments, alt/title/aria attributes, hidden inputs and JSON-LD; Markdown comments and image alt text; hidden, white and tiny runs, comments and properties in Word files; invisible (render mode 3/7), white and sub-1-pt text in PDFs with ToUnicode and CID-font support (Python package).
- Invisible Unicode: tag characters (decoded), variation-selector smuggling (decoded), zero-width word splits, bidi overrides, look-alike letters; normal Urdu, Persian, Indic, CJK, emoji and flag sequences left alone.
- Instruction rules: overrides in 9 languages and Roman Urdu, notes to AI, review and ranking directives, task hijacking (AgentDojo, InjecAgent), agent actions, data requests, exfiltration instructions and images, prompt leaks, personas, chat tokens, container and JSON breakouts, fake UI ids, base64-hidden instructions; text normalization against full-width, math, look-alike, spaced and smuggled characters.
- E-commerce: lures in reviews (outside offers, contact details, other sellers), outside links and images in user content, near-duplicate review campaigns, retrieval bait against your real customer questions.
- Records from JSONL, CSV and JSON exports; folders; reports as text, Markdown, JSON and SARIF; visible-text export for indexing; `filterDocuments` / `filter_documents` for LangChain and LlamaIndex; spotlighting (datamark, delimit, encode).
- Evaluated on InjecAgent, AgentDojo templates, BIPIA, 22,642 real reviews and 2,137 real documents (see README).
