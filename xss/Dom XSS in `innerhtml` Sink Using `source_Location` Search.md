# PortSwigger Lab: DOM XSS in innerHTML sink using source location.search

**Difficulty:** Apprentice  
**Target:** PortSwigger Web Security Academy

## Objective

The goal of this lab is to exploit a DOM-based Cross-Site Scripting (XSS) vulnerability in the blog's search functionality. The application reads user-controlled input from the `location.search` query string and assigns it directly to an `innerHTML` sink. To solve the lab, I need to inject a payload that executes the `alert()` function in the browser.

## The Vulnerability Concept

DOM-based XSS occurs when client-side JavaScript reads attacker-controlled data from an untrusted **source** (such as `window.location.search`) and passes it into a dangerous **sink** that supports dynamic HTML or code execution (such as `element.innerHTML`) without proper sanitization or encoding.

In this lab, the client-side script extracts the `search` query parameter using `URLSearchParams` and writes it straight into the `searchMessage` element via `innerHTML`:

```javascript
function doSearchQuery(query) {
    document.getElementById('searchMessage').innerHTML = query;
}
var query = (new URLSearchParams(window.location.search)).get('search');
if (query) {
    doSearchQuery(query);
}
```

A key browser behavior with `innerHTML` is that, per the HTML5 specification, `<script>` elements inserted via `innerHTML` will **not** execute. However, attackers can bypass this limitation by injecting other HTML elements that trigger JavaScript through inline event handlers—such as `<img>` with `onerror` or `<svg>` with `onload`.

## Step-by-Step Exploitation

### 1. Reconnaissance & Lab Setup

I started by reviewing the lab description on PortSwigger Web Security Academy to confirm the target vulnerability: a DOM XSS in the search functionality using `location.search` as the source and `innerHTML` as the sink.

![Lab overview for DOM XSS in innerHTML sink using source location.search](images/Dom%20XSS%20in%20`innerhtml`%20Sink%20Using%20`source.location`%20Search/lab_overview.png)

### 2. Testing Initial `<script>` Injection

Next, I launched the lab instance at `https://0a04005f04c62395810b7ff4000300a4.web-security-academy.net` and entered a standard `<script>` probe into the blog search bar:

```html
<script>alert('hello world')</script>
```

![Entering a basic script tag payload into the blog search input](images/Dom%20XSS%20in%20`innerhtml`%20Sink%20Using%20`source.location`%20Search/blog_home_script_attempt.png)

After submitting the search, the browser navigated to `https://0a04005f04c62395810b7ff4000300a4.web-security-academy.net/?search=<script>alert('hello+world')<%2Fscript>`. The page displayed `0 search results for ''`, and no alert dialog popped up.

![Search results page showing empty quotes with no alert triggered](images/Dom%20XSS%20in%20`innerhtml`%20Sink%20Using%20`source.location`%20Search/search_empty_results.png)

### 3. Inspecting the DOM & Identifying the Sink

To understand why the payload rendered invisibly without executing, I opened the browser's DevTools Inspector. Inside `<section class="blog-header">`, I confirmed that `<script>alert('hello world')</script>` was indeed injected unescaped inside `<span id="searchMessage">`. Directly below the `<h1>` element, I found the vulnerable `doSearchQuery()` function assigning `query` directly to `document.getElementById('searchMessage').innerHTML`.

![DevTools Inspector showing the injected script tag inside searchMessage and the vulnerable innerHTML sink](images/Dom%20XSS%20in%20`innerhtml`%20Sink%20Using%20`source.location`%20Search/dom_inspector_innerhtml_sink.png)

Because modern browsers intentionally block `<script>` tags added via `innerHTML`, I needed an event-handler-based HTML payload instead.

### 4. Crafting and Injecting the Event-Handler Payload

I returned to the search bar and entered an `<img>` tag with an invalid source and an `onerror` event handler:

```html
<img src=1 onerror=alert(1)>
```

**How the payload works:**
- `<img src=1 ...>`: Injects an image element into `<span id="searchMessage">` and instructs the browser to load a non-existent resource (`1`).
- `onerror=alert(1)`: When the image fails to load, the browser fires the `onerror` event handler, executing `alert(1)` in the page's context.

![Entering the img onerror XSS payload into the search input](images/Dom%20XSS%20in%20`innerhtml`%20Sink%20Using%20`source.location`%20Search/payload_in_search_input.png)

### 5. Execution and Verification

Upon clicking **Search**, the browser navigated to `https://0a04005f04c62395810b7ff4000300a4.web-security-academy.net/?search=<img+src%3D1+onerror%3Dalert(1)>`. The invalid image source immediately failed to load, firing the `onerror` handler and triggering the `alert(1)` dialog.

![Browser alert dialog confirming DOM XSS execution](images/Dom%20XSS%20in%20`innerhtml`%20Sink%20Using%20`source.location`%20Search/dom_xss_onerror_poc.png)

After dismissing the alert popup, the page finished rendering the broken image placeholder inside the search results heading.

![Broken image placeholder rendered inside the search results heading](images/Dom%20XSS%20in%20`innerhtml`%20Sink%20Using%20`source.location`%20Search/broken_image_rendered.png)

I verified the injection in DevTools Inspector, which showed `<img src="1" onerror="alert(1)">` parsed as an active DOM node with an attached `event` handler inside `<span id="searchMessage">`.

![DevTools Inspector confirming the injected img element with an active event handler](images/Dom%20XSS%20in%20`innerhtml`%20Sink%20Using%20`source.location`%20Search/dom_inspector_img_injection.png)

Finally, navigating back to the home page confirmed that the lab was solved with the **Congratulations, you solved the lab!** banner.

![Lab solved confirmation banner](images/Dom%20XSS%20in%20`innerhtml`%20Sink%20Using%20`source.location`%20Search/lab_solved_banner.png)

## Remediation

1. **Use Safe Text Sinks (`textContent` or `innerText`):** Replace `innerHTML` with `document.getElementById('searchMessage').textContent = query;`. This treats the input strictly as plain text rather than parsing it as HTML, neutralizing any injected tags or event handlers.
2. **Sanitize HTML When Rich Rendering Is Required:** If rendering dynamic HTML is strictly necessary, sanitize all untrusted input before passing it to `innerHTML` using a well-maintained library such as **DOMPurify**.
3. **Implement a Content Security Policy (CSP):** Deploy a strict CSP header that disallows inline scripts and event handlers (`script-src 'self'` without `'unsafe-inline'`) to provide defense-in-depth against DOM-based XSS.
