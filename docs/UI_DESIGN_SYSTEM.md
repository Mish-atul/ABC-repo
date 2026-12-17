# Interface rules

Tokens live at the top of `frontend/src/styles.css`. Components use token names, never raw values.

- **Status is shape plus text.** Tick for good, ring for informational, triangle for caution, diamond for serious, square for critical, dash for neutral. Colour only supports the shape. Unknown backend values fall back to a readable neutral label.
- **Red is for critical states and destructive buttons only.**
- **Tables first.** Lists use `ListPage`, which keeps filters, sort and page in the URL and has separate messages for empty, filtered-empty, failed and stale data.
- **Monospace** for hosts, paths, hashes and IDs. Short names never break across lines in a table.
- **One primary button** per view or panel.
- **Destructive or sensitive actions** use `ReasonDialog`. It stays open until the server accepts the change.
- **Evidence** opens in a drawer whose ID is in the URL.
- **Words matter.** Use observed, documented, inferred, candidate, unknown and not contacted in their defined sense. Never write "secure" or "safe" about an asset.
- **No placeholder numbers.** Every count comes from the API and links to the rows behind it.

## Widths

| CSS width | Layout |
|---|---|
| 1181 and above | Sidebar, two-column panels |
| 1024 to 1180 | Sidebar, one column |
| 721 to 1023 | Menu button, one column, tables scroll inside their own region |
| 720 and below | Each table row becomes a labelled record; a "Sort by" control replaces the headers |

## Acceptance

`e2e/02-layout.spec.ts` opens every screen at 1440, 1280, 1024, 768, 390 and 360 pixels and at 125% and 150% zoom. It fails on page overflow, clipped labels, covered controls and split names, and runs axe at 1440 and 390. Screens were also reviewed by eye by the coding agent; reference images are in `docs/evidence/ui`. A human review and a screen-reader pass are still open.
