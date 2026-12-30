# PortSwigger Lab: Blind OS command injection with time delays

**Difficulty:** Practitioner
**Target:** PortSwigger Web Security Academy

## Objective

This lab contains a blind OS command injection vulnerability in the feedback submission function. The application executes a shell command containing the user-supplied feedback details, but critically, the output of that command is never returned in the HTTP response. To solve the lab, I needed to exploit this blind injection point to cause a 10-second time delay, proving command execution without being able to see any direct output.

![Lab description page](images/Blind%20OS%20Command%20Injection%20Time%20Delays/Lab%20description%20page.png)

## The Vulnerability Concept

Unlike the earlier "simple case" lab, this vulnerability is **blind**: the server-side script almost certainly concatenates one or more of the feedback form fields (`name`, `email`, `subject`, `message`) into a shell command, but the raw stdout/stderr of that command is never echoed back in the HTTP response. This means traditional payloads like `whoami` or `cat` are useless on their own, since there is no visible output to read.

Because direct output can't be observed, the standard technique is a **time-based (blind) oracle**: inject a command that has no side effect on the response other than making the backend process pause for a measurable, attacker-controlled duration — in this case `ping -c 10 8.8.8.8`, which sends 10 ICMP echo requests and takes roughly 10 seconds to complete. If the response time increases by approximately that amount, the injected command was executed server-side, confirming the vulnerability even though no output is ever visible.

The injection point behaves conceptually like:

```bash
# pseudocode of the vulnerable backend logic
send_feedback_email("$name", "$email", "$subject", "$message")
# where one of these fields is passed unsanitized into a shell command
```

## Step-by-Step Exploitation & Automation Workflow

### 1. Reconnaissance

I opened the lab from the dashboard. The description confirmed the vulnerability was blind — the command's output is not returned — and that the goal was to cause a 10-second delay to prove execution.

I accessed the lab and landed on the shop's homepage.

![Shop homepage listing products](images/Blind%20OS%20Command%20Injection%20Time%20Delays/Shop%20homepage%20listing%20products.png)

### 2. Inspecting the Feedback Function

I navigated to the **Submit feedback** page (`/feedback`), which presents a form with `Name`, `Email`, `Subject`, and `Message` fields. I filled it with placeholder test values to establish a baseline request.

![Feedback form filled with test values](images/Blind%20OS%20Command%20Injection%20Time%20Delays/Feedback%20form%20filled%20with%20test%20values.png)

Submitting the form returned a generic "Thank you for submitting feedback!" confirmation message, with no indication in the response of any backend processing.

![Feedback form submitted successfully with confirmation message](images/Blind%20OS%20Command%20Injection%20Time%20Delays/Feedback%20form%20submitted%20successfully%20with%20confirmation%20message.png)

### 3. Intercepting and Analyzing Traffic Interception

With Burp Suite's proxy capturing traffic, I sent the baseline feedback submission to Repeater to analyze the request structure. The baseline request was:

```http
POST /feedback HTTP/2
Host: 0aff008d04b85c1a80acd5e600e500b4.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 95

csrf=d8QzlWiQl84M4EWy7lDavAlxiqIs7OrL&name=test&email=test%40test.com&subject=test&message=test
```

The corresponding response was:

```http
HTTP/2 200 OK
Content-Type: application/json; charset=utf-8
Content-Length: 2

{}
```

![Burp Repeater showing baseline feedback request and {} JSON response](images/Blind%20OS%20Command%20Injection%20Time%20Delays/Burp%20Repeater%20showing%20baseline%20feedback%20request%20and%20response.png)

### 4. Crafting and Injecting the Payload

I targeted the `email` parameter, since email fields are a common injection point for backend scripts (e.g., scripts that validate or pipe the address to a mail command). I appended a URL-encoded `&` (`%26`) followed by a `ping` command:

```
email=test%40test.com%26ping+-c+10+8.8.8.8+%23
```

**How the payload works:**
- `%26` decodes to `&`, breaking out of the original command context as a shell command separator.
- `ping+-c+10+8.8.8.8` runs `ping -c 10 8.8.8.8`, sending 10 ICMP packets (roughly a 10-second operation).
- `%23` decodes to `#`, commenting out any trailing characters from the original parameter value so the injected command isn't followed by unexpected arguments.

An initial attempt with an incomplete/malformed version of the payload returned quickly (342 milliseconds) with the same `{}` JSON response, indicating no delay was triggered yet.

![Repeater showing an in-progress payload still returning the fast {} response](images/Blind%20OS%20Command%20Injection%20Time%20Delays/Repeater%20showing%20an%20in-progress%20payload%20still%20returning%20the%20fast%20response.png)

### 5. Execution and Verification

After completing the payload correctly and sending the request, the response took **10,613 milliseconds** (~10.6 seconds) to return — closely matching the expected delay from `ping -c 10`. The response body also changed to a `500 Internal Server Error` with `"Could not save"`, which is expected since the shell metacharacters corrupted the original command, but the delay itself was the proof of execution:

```http
HTTP/2 500 Internal Server Error
Content-Type: application/json; charset=utf-8
Content-Length: 16

"Could not save"
```

![Burp Repeater showing the 10,613ms delayed 500 response confirming blind command execution](images/Blind%20OS%20Command%20Injection%20Time%20Delays/Burp%20Repeater%20showing%20the%2010,613ms%20delayed%20500%20response%20confirming%20blind%20command%20execution.png)

This confirmed successful blind OS command injection via the time-based oracle, and the application registered the lab as solved.

![Lab solved confirmation banner](images/Blind%20OS%20Command%20Injection%20Time%20Delays/Lab%20solved%20confirmation%20banner.png)

## Remediation

1. **Avoid passing user input to OS commands entirely.** Use built-in library functions (e.g., a proper mail-sending API/library) instead of shelling out to construct commands from user-supplied form fields like `email` or `name`.
2. **Use strict input validation and allow-lists.** Validate fields such as `email` against a strict format (e.g., RFC-compliant email regex) and reject any input containing shell metacharacters (`&`, `|`, `;`, `#`, backticks, `$()`, etc.) before it reaches any command execution context.
3. **Use parameterized/argument-array execution instead of string concatenation.** If a subprocess must be invoked, pass each argument as a discrete, non-interpolated array element so that shell metacharacters in user input are never given special meaning, even if validation is bypassed.
