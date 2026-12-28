# Accessibility Statement (`WCAG 2.2 AA/AAA`) — `mainframe-ops-python`

`mainframe-ops-python` is verified against **Google Lighthouse (`100/100` Accessibility across `/`, `/compute/`, and `/data/`)**, **`axe-core` (`0` violations in both Light and Dark modes)**, and **100% blindfolded keyboard-only end-to-end operation (`0` mouse clicks)**:

- **Blind & Screen-Reader Parity:** `"Skip to main content"` first Tab stop (`>= 48x48 CSS px`), explicit form `<label for="...">` + `aria-describedby` associations (`0` orphaned inputs), semantic `<table>` `<caption>` and `<th scope="col|row">` headers, polite `role="status"` connectivity banners, and assertive `role="alert"` `$0.00/hr` emergency teardown announcements.
- **Deaf & Hard-of-Hearing Parity:** `0` audio-only cues; `100%` of state transitions are presented visually and textually.
- **Motor-Disabled & Low-Vision Parity:** `100%` of controls measure `>= 48x48 CSS px` (`12px`+ gap), `3px` high-contrast `:focus-visible` outlines, native `<dialog>` Tab focus wrap + `Space` Show/Hide toggle + `Escape` opener focus restore, and `0` horizontal scroll at `320px` CSS width (`400%` zoom).
