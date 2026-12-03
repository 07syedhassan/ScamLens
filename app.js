const $ = (selector) => document.querySelector(selector);

let mode = "text";
let reportText = "";

const rules = [
  ["Urgent or threatening language", /\b(urgent|immediately|act now|within \d+ hours?|account suspended|final warning|limited time|expires today|right now|don't delay|do not delay|last chance|within \d+ minutes?|failure to comply|before it expires)\b/i, 18, "The message pressures you to act quickly or threatens a consequence."],
  ["Requests for passwords or verification codes", /\b(password|one[- ]time password|otp|verification code|security code|pin code|login credentials|passcode|2fa code|authentication code)\b/i, 28, "Never disclose passwords, PINs or one-time verification codes."],
  ["Unexpected prize or giveaway", /\b(you (have )?won|winner|prize|giveaway|claim your reward|congratulations|free gift|cash reward|lucky draw|selected for an exclusive offer)\b/i, 20, "Unexpected prizes and giveaways can be used to collect information or fees."],
  ["Payment, transfer or advance-fee demand", /\b(registration fee|recruitment fee|processing fee|advance fee|pay (a )?(fee|tax|charge)|send money|wire transfer|gift card|deposit now|payment required|transfer the amount|make (a )?payment|advance payment|recovery agent|pending payment|pay immediately|personal bank account)\b/i, 25, "Unexpected payment demands or unusual payment instructions deserve independent verification."],
  ["Authority, company or brand impersonation", /\b(bank security|government department|police|tax authority|customs|support team|customer support|security support|facebook|instagram|whatsapp|tiktok|microsoft|apple support|paypal|your bank|bank representative|technical support|recovery agent)\b/i, 15, "The sender claims to represent a trusted organization. Verify through its official channel."],
  ["Suspicious job or income promise", /\b(work(?:ing)? from home|easy money|guaranteed income|no experience required|daily earnings|earn \$?\d+ daily|job offer|work online|instant income|high salary|earn money fast|part[- ]time online job)\b/i, 20, "Unusually easy earnings or unrealistic job promises can indicate an employment scam."],
  ["Sensitive personal or financial information", /\b(national id|identity card|passport number|bank details|bank account|account number|card number|cvv|date of birth|personal information|transaction screenshot|payment screenshot|login details)\b/i, 22, "Sharing identity, login or financial information with an unverified sender is risky."],
  ["Account suspension or closure threat", /\b(account (has been |is |will be )?(suspended|blocked|disabled|restricted|terminated|deleted|closed)|permanently deleted|permanent account closure|restore access|prevent account suspension|violated our (community )?guidelines|unusual activity|suspicious activity|legal action)\b/i, 22, "Threats of account suspension, deletion or legal action are commonly used to create panic."],
  ["Fake verification or account-recovery request", /\b(verify your identity|confirm your identity|verify your account|account verification|restore your account|reactivate your account|avoid account closure|avoid suspension|confirm your login|secure your account)\b/i, 18, "Unexpected verification or recovery requests may be attempts to steal account access."],
  ["Fake customer-support contact", /\b(contact our (support|security) team|send us your (password|otp|verification code)|reply with your (password|otp|code)|security department|account recovery agent|message our support|support agent)\b/i, 20, "A genuine support team should not ask you to send your password or one-time code in a message."],
  ["Suspicious link shortener", /(bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|shorturl\.at|ow\.ly|buff\.ly|rebrand\.ly|lnkd\.in)/i, 18, "Shortened links hide their final destination."],
  ["Excessive punctuation or capitalization", /([!?$])\1{2,}|[A-Z]{8,}/, 7, "Unusual punctuation or capitalization can be a weak warning sign."]
];

const trustedBrands = [
  "paypal", "google", "microsoft", "apple", "amazon",
  "facebook", "instagram", "whatsapp", "netflix",
  "binance", "easypaisa", "jazzcash", "daraz",
  "linkedin", "youtube", "tiktok", "twitter", "x",
  "samsung", "spotify", "dropbox", "telegram"
];

const shorteners = [
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
  "cutt.ly", "rb.gy", "shorturl.at", "ow.ly",
  "buff.ly", "rebrand.ly", "lnkd.in"
];

const suspiciousExtensions = [
  "zip", "mov", "click", "top", "xyz", "work",
  "support", "gq", "tk", "ml", "cf"
];

const multipartSuffixes = [
  "co.uk", "com.au", "com.pk", "co.in",
  "com.br", "co.nz", "com.sg"
];

function addFinding(findings, name, explanation) {
  if (!findings.some((item) => item[0] === name)) {
    findings.push([name, explanation]);
  }
}

function normalizeBrandText(value) {
  return value.toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/@/g, "a");
}

function editDistance(a, b) {
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);

  for (let i = 1; i <= a.length; i++) {
    let previous = row[0];
    row[0] = i;

    for (let j = 1; j <= b.length; j++) {
      const old = row[j];
      row[j] = Math.min(
        row[j] + 1,
        row[j - 1] + 1,
        previous + (a[i - 1] === b[j - 1] ? 0 : 1)
      );
      previous = old;
    }
  }

  return row[b.length];
}

function isIPHost(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

function getMainDomain(host) {
  const parts = host.toLowerCase().split(".");
  if (parts.length <= 2) return host.toLowerCase();

  const lastTwo = parts.slice(-2).join(".");
  if (multipartSuffixes.includes(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }

  return lastTwo;
}

function cleanURLInput(raw) {
  return raw.trim().replace(/[),.!?]+$/, "");
}

function urlCheck(raw) {
  let score = 0;
  const findings = [];
  let url;

  try {
    const input = cleanURLInput(raw);
    url = new URL(input.includes("://") ? input : "https://" + input);

    if (!["http:", "https:"].includes(url.protocol)) {
      throw new Error("Unsupported protocol");
    }
  } catch {
    return {
      score: 35,
      findings: [["Link could not be parsed", "The supplied text does not look like a valid web address."]]
    };
  }

  const host = url.hostname.toLowerCase();
  const mainDomain = getMainDomain(host);
  const domainParts = mainDomain.split(".");
  const extension = domainParts[domainParts.length - 1];

  function add(name, explanation, points) {
    score += points;
    addFinding(findings, name, explanation);
  }

  if (url.protocol !== "https:") {
    add("No HTTPS", "The connection is not using HTTPS. This alone does not prove a scam.", 18);
  }

  if (isIPHost(host)) {
    add("Raw IP address", "A website using a direct IP address deserves additional scrutiny.", 25);
  }

  if (host.includes("xn--")) {
    add("Encoded international domain", "Some lookalike domains use special character encoding.", 20);
  }

  if (/[^\x00-\x7F]/.test(host)) {
    add("Unicode characters in domain", "Lookalike characters from other alphabets can imitate familiar domains.", 18);
  }

  if (host.split(".").length >= 5) {
    add("Many nested subdomains", "The actual registered domain may be difficult to identify.", 12);
  }

  if (host.length > 35) {
    add("Unusually long domain", "Long domains can disguise the destination.", 8);
  }

  if (url.username || url.password) {
    add("Credentials embedded in URL", "URLs containing embedded credentials are unusual and potentially deceptive.", 25);
  }

  if (shorteners.some((item) => host === item || host.endsWith("." + item))) {
    add("URL shortener detected", "The final destination is hidden behind a shortened address.", 18);
  }

  if (suspiciousExtensions.includes(extension)) {
    add("Uncommon domain extension", "This domain extension is sometimes used in deceptive campaigns. It is not proof of fraud.", 10);
  }

  if (/login|verify|secure|account|update|wallet|payment|claim|prize/i.test(host)) {
    add("Sensitive-action wording in domain", "Inspect the registered domain carefully before entering information.", 12);
  }

  if (url.port && !["80", "443"].includes(url.port)) {
    add("Non-standard web port", "The address uses a non-standard port. Verify the destination before proceeding.", 10);
  }

  if (url.pathname.length > 90 || url.search.length > 100) {
    add("Unusually long URL path or query", "Long address components can conceal the purpose of a link.", 7);
  }

  if (/%[0-9a-f]{2}/i.test(url.href)) {
    add("Encoded URL characters", "Encoded address components can make a destination harder to inspect.", 5);
  }

  const brandInHost = trustedBrands.find((brand) =>
    host.includes(brand) && !mainDomain.startsWith(brand + ".")
  );

  if (brandInHost) {
    add("Brand name used outside its main domain", `The address contains "${brandInHost}" but does not appear to use its normal main domain.`, 22);
  }

  const normalizedDomain = normalizeBrandText(mainDomain.split(".")[0]);

  for (const brand of trustedBrands) {
    if (normalizedDomain === brand) continue;

    if (
      normalizedDomain.includes(brand) ||
      (normalizedDomain.length >= 5 && editDistance(normalizedDomain, brand) === 1)
    ) {
      add("Possible lookalike brand domain", `The domain resembles the name of ${brand}. Check the exact registered domain independently.`, 22);
      break;
    }
  }

  const redirectParameters = [
    "redirect", "redirect_url", "redirect_uri",
    "return", "returnurl", "continue", "next",
    "url", "target", "dest", "destination"
  ];

  const redirectValue = redirectParameters
    .map((key) => url.searchParams.get(key))
    .find((value) => value && /^https?:\/\//i.test(value));

  if (redirectValue) {
    add("External redirect parameter", "The URL contains a parameter pointing to another website. Its final destination should be checked.", 15);
  }

  if (/https?:%2f%2f|https?:\/\//i.test(url.search)) {
    add("Possible embedded destination", "The URL query appears to contain another web address.", 10);
  }

  return {
    score: Math.min(100, score),
    findings,
    host
  };
}

function phishingPatternCheck(text) {
  let score = 0;
  const findings = [];

  const patterns = [
    ["Fake login-page language", /\b(login|sign in|log in|access your account|webmail login|login portal)\b/i, 12, "The content directs the recipient toward an account login. Confirm that the destination is the official website."],
    ["Account recovery manipulation", /\b(recover your account|account recovery|unlock your account|restore access|reactivate account|reset your password)\b/i, 16, "Unexpected recovery instructions can be used to steal account credentials."],
    ["Fake banking or payment action", /\b(bank account verification|verify your bank|confirm card|update payment method|payment failed|card blocked|wallet verification|bank transfer pending|release your payment)\b/i, 20, "The message uses banking or payment language to encourage a sensitive action."],
    ["Credential collection language", /\b(enter your password|submit your password|provide your otp|enter otp|share your pin|confirm your credentials|enter your card details|input your cvv)\b/i, 25, "The message explicitly asks for credentials or financial authentication information."],
    ["Suspicious verification link request", /\b(click (here|the link)|tap (here|the link)|visit the link|open the link|follow this link).{0,80}\b(verify|login|account|payment|confirm|secure)\b/i, 16, "The message connects a link-click instruction with an account or verification action."],
    ["Fake security alert", /\b(unusual login attempt|unauthorized login|security alert|suspicious login attempt|account compromised|account has been hacked)\b/i, 14, "A security warning may be used to create fear and push the recipient toward a fraudulent link."],
    ["One-time-code interception", /\b(send|forward|reply with|share|tell us|provide).{0,35}\b(otp|one[- ]time code|verification code|security code|authentication code)\b/i, 28, "A request to send a one-time code to another person is a serious warning sign."],
    ["Payment confirmation deception", /\b(payment confirmation|confirm the transaction|release funds|receive your payment|claim payment|refund processing)\b/i, 14, "The message may be attempting to collect information under the pretext of a payment or refund."]
  ];

  for (const [name, regex, points, explanation] of patterns) {
    if (regex.test(text)) {
      score += points;
      addFinding(findings, name, explanation);
    }
  }

  return { score, findings };
}

function emailPhishingCheck(rawEmail) {
  let score = 0;
  const findings = [];

  function add(name, explanation, points) {
    if (!findings.some((item) => item[0] === name)) {
      score += points;
      findings.push([name, explanation]);
    }
  }

  const normalized = rawEmail.replace(/\r\n/g, "\n");
  const headerEnd = normalized.indexOf("\n\n");
  const headerText = headerEnd >= 0
    ? normalized.slice(0, headerEnd)
    : normalized;

  const unfoldedHeaders = headerText.replace(/\n[ \t]+/g, " ");
  const headers = {};

  for (const line of unfoldedHeaders.split("\n")) {
    const match = line.match(/^([A-Za-z0-9-]+):\s*(.*)$/);
    if (match) {
      const key = match[1].toLowerCase();
      headers[key] = headers[key]
        ? headers[key] + ", " + match[2]
        : match[2];
    }
  }

  const from = headers.from || "";
  const replyTo = headers["reply-to"] || "";
  const returnPath = headers["return-path"] || "";
  const authResults = headers["authentication-results"] || "";
  const receivedSPF = headers["received-spf"] || "";

  function getEmailAddress(value) {
    const angleMatch = value.match(/<([^<>]+)>/);
    const candidate = angleMatch ? angleMatch[1] : value;
    const match = candidate.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
    return match ? match[0].toLowerCase() : "";
  }

  function getDomain(address) {
    return address.includes("@") ? address.split("@").pop().toLowerCase() : "";
  }

  const fromAddress = getEmailAddress(from);
  const replyAddress = getEmailAddress(replyTo);
  const returnAddress = getEmailAddress(returnPath);

  if (fromAddress && replyAddress && getDomain(fromAddress) !== getDomain(replyAddress)) {
    add("Sender and Reply-To mismatch", "Replies may be sent to a different domain than the visible sender. Verify the address independently.", 25);
  }

  if (fromAddress && returnAddress && getDomain(fromAddress) !== getDomain(returnAddress)) {
    add("Return-Path mismatch", "The technical return address differs from the visible sender domain. This can be legitimate, but deserves review.", 12);
  }

  const displayName = from.replace(/<[^<>]*>/g, "").replace(/["']/g, "").trim();
  const senderDomain = getDomain(fromAddress);

  const emailBrands = [
    ["paypal", "paypal.com"],
    ["google", "google.com"],
    ["microsoft", "microsoft.com"],
    ["apple", "apple.com"],
    ["amazon", "amazon.com"],
    ["facebook", "facebook.com"],
    ["instagram", "instagram.com"],
    ["netflix", "netflix.com"],
    ["binance", "binance.com"],
    ["linkedin", "linkedin.com"],
    ["easypaisa", "easypaisa.com.pk"],
    ["jazzcash", "jazzcash.com.pk"],
    ["daraz", "daraz.pk"]
  ];

  for (const [brand, officialDomain] of emailBrands) {
    if (
      displayName.toLowerCase().includes(brand) &&
      senderDomain &&
      senderDomain !== officialDomain &&
      !senderDomain.endsWith("." + officialDomain)
    ) {
      add("Possible email brand impersonation", `The display name mentions ${brand}, but the sender address uses a different domain.`, 25);
      break;
    }
  }

  const authenticationText = (authResults + " " + receivedSPF).toLowerCase();

  if (/\bspf=fail\b|\bspf=softfail\b|\bspf=permerror\b|\bspf=temperror\b/.test(authenticationText)) {
    add("SPF authentication warning", "The supplied email headers report an SPF failure or error.", 20);
  }

  if (/\bdkim=fail\b|\bdkim=permerror\b|\bdkim=temperror\b/.test(authenticationText)) {
    add("DKIM authentication warning", "The supplied email headers report a DKIM failure or error.", 20);
  }

  if (/\bdmarc=fail\b|\bdmarc=permerror\b|\bdmarc=temperror/.test(authenticationText)) {
    add("DMARC authentication warning", "The supplied email headers report a DMARC failure or error.", 25);
  }

  const attachmentText = rawEmail.match(
    /(?:filename\*?=|name\*?=)["']?[^;"'\r\n]+/gi
  ) || [];

  const attachmentNames = attachmentText.join(" ") + " " + rawEmail;

  if (/\.(exe|scr|js|jse|vbs|vbe|bat|cmd|ps1|msi|hta|jar|iso|img)\b/i.test(attachmentNames)) {
    add("Potentially dangerous attachment", "The email appears to reference an executable, script or disk-image attachment. Do not open it unless independently verified.", 25);
  }

  if (/\.(docm|xlsm|pptm)\b/i.test(attachmentNames)) {
    add("Macro-enabled Office attachment", "The email references an Office document format that can contain macros. Treat unexpected files cautiously.", 18);
  }

  if (/\bContent-Disposition:\s*attachment\b/i.test(rawEmail)) {
    add("Email contains an attachment", "An attachment is present. Its safety cannot be established from its filename alone.", 5);
  }

  if (!fromAddress && /^(from|reply-to|return-path):/im.test(headerText)) {
    add("Sender address could not be parsed", "The supplied sender header could not be reliably interpreted.", 8);
  }

  return { score: Math.min(100, score), findings };
}

function screenshotScamCheck(text) {
  let score = 0;
  const findings = [];

  function add(name, explanation, points) {
    if (!findings.some((item) => item[0] === name)) {
      score += points;
      findings.push([name, explanation]);
    }
  }

  const patterns = [
    ["Payment receipt claim", /\b(payment successful|payment completed|transaction successful|payment received|transfer successful|money sent successfully)\b/i, 12, "The screenshot contains a payment-success claim. This text alone does not prove that money was transferred."],
    ["Unverified transaction confirmation", /\b(transaction id|transaction reference|reference number|receipt number|payment reference|transaction number)\b/i, 8, "A transaction reference is shown, but it cannot be independently verified from the screenshot."],
    ["Urgent payment-release request", /\b(release payment|release funds|unlock payment|clear payment|confirm payment immediately|payment pending.*fee)\b/i, 25, "The screenshot contains language commonly associated with advance-fee or payment-release scams."],
    ["Fake refund or reversal claim", /\b(refund approved|refund released|refund processing|money reversal|payment reversed|refund confirmation)\b/i, 12, "A refund claim should be checked directly with the bank or payment provider."],
    ["Suspicious payment fee", /\b(verification fee|release fee|clearance fee|withdrawal fee|processing charge|activation fee)\b/i, 22, "A request to pay an additional fee to release or verify money deserves careful scrutiny."],
    ["Payment through an individual account", /\b(send payment to|transfer to personal account|personal account number|pay this individual|send money to this number)\b/i, 20, "The screenshot appears to direct payment to an individual or personal account."],
    ["Unverified payment proof", /\b(proof of payment|payment screenshot|transaction screenshot|bank transfer proof|payment slip|deposit slip)\b/i, 8, "A screenshot or payment slip is not sufficient evidence that funds have reached your account."],
    ["Fake prize payment", /\b(prize money|winning amount|lottery payment|claim your prize|reward payment|congratulations winner)\b/i, 20, "Prize and reward claims can be used to persuade people to pay fees or disclose information."],
    ["Sensitive financial information visible", /\b(account number|card number|cvv|pin code|bank details|otp|verification code)\b/i, 15, "The screenshot may contain sensitive financial or authentication information. Avoid sharing it publicly."],
    ["Suspicious payment status", /\b(payment pending|transaction pending|awaiting confirmation|payment on hold|transfer on hold)\b/i, 10, "A pending status does not establish that payment has been received."]
  ];

  for (const [name, regex, points, explanation] of patterns) {
    if (regex.test(text)) {
      add(name, explanation, points);
    }
  }

  return { score: Math.min(100, score), findings };
}

function textCheck(text) {
  let score = 0;
  const findings = [];

  const screenshotResult = screenshotScamCheck(text);
  score += screenshotResult.score;
  screenshotResult.findings.forEach((finding) =>
    addFinding(findings, finding[0], finding[1])
  );

  const emailResult = emailPhishingCheck(text);
  score += emailResult.score;
  emailResult.findings.forEach((finding) =>
    addFinding(findings, finding[0], finding[1])
  );

  for (const [name, regex, points, explanation] of rules) {
    if (regex.test(text)) {
      score += points;
      addFinding(findings, name, explanation);
    }
  }

  const phishing = phishingPatternCheck(text);
  score += phishing.score;
  phishing.findings.forEach((finding) =>
    addFinding(findings, finding[0], finding[1])
  );

  if (findings.length >= 3) {
    score += 12;
    addFinding(findings, "Multiple warning signs", "Several different scam indicators appear together.");
  }

  const links = text.match(/(?:https?:\/\/|www\.)[^\s<>"']+/gi) || [];
  const uniqueLinks = [...new Set(links.map(cleanURLInput))].slice(0, 5);

  for (const link of uniqueLinks) {
    const result = urlCheck(link);
    score += Math.round(result.score * 0.7);

    result.findings.forEach((finding) =>
      addFinding(findings, "Link: " + finding[0], finding[1])
    );
  }

  return { score: Math.min(100, score), findings };
}

function show(result, source) {
  const score = Math.min(100, result.score);
  const level = score >= 55 ? "HIGH RISK" : score >= 25 ? "CAUTION" : "LOW SIGNALS FOUND";

  $("#badge").textContent = level;
  $("#badge").className = "risk " + (score >= 55 ? "high" : score < 25 ? "low" : "");
  $("#score").textContent = score + "/100";
  $("#fill").style.width = score + "%";

  $("#summary").textContent =
    score >= 55
      ? "Several warning signs were detected. Do not click links, send money or share information until independently verified."
      : score >= 25
        ? "Some warning signs were detected. Treat this content cautiously and verify the sender and destination."
        : "Few known warning signs matched. This does not establish that the content is legitimate or safe.";

  $("#findings").replaceChildren();

  const displayedFindings = result.findings.length
    ? result.findings
    : [["No matching patterns", "No known warning patterns were detected. This is not proof of safety."]];

  displayedFindings.forEach((finding) => {
    const li = document.createElement("li");
    const bold = document.createElement("b");
    bold.textContent = finding[0] + " — ";
    li.append(bold, document.createTextNode(finding[1]));
    $("#findings").append(li);
  });

  $("#steps").replaceChildren();

  const steps = score >= 55
    ? [
        "Do not click links or open attachments.",
        "Do not share passwords, one-time codes or financial details.",
        "Contact the organization through an official channel found independently.",
        "If you paid or shared financial details, contact your bank promptly."
      ]
    : [
        "Do not act under pressure.",
        "Check the sender and domain independently.",
        "Never disclose passwords or one-time codes.",
        "Use the official app or website for account or payment issues."
      ];

  steps.forEach((step) => {
    const li = document.createElement("li");
    li.textContent = step;
    $("#steps").append(li);
  });

  reportText = `ScamLens Assessment
${level} (${score}/100)
Input: ${source}

${displayedFindings.map((finding) => "- " + finding[0] + ": " + finding[1]).join("\n")}

Preliminary rule-based assessment; not a guarantee.`;

  $("#results").classList.remove("hidden");
  $("#results").scrollIntoView({ behavior: "smooth" });
}


// Tab switching
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((item) =>
      item.classList.toggle("active", item === tab)
    );

    mode = tab.dataset.mode;

    $("#inputLabel").textContent = mode === "url"
      ? "Paste the website address you want to check"
      : "Paste the message or email you received";

    $("#content").placeholder = mode === "url"
      ? "https://example.com"
      : "Paste the suspicious message or email here...";

    $("#hint").textContent = mode === "url"
      ? "Do not open the link just to check it."
      : "Remove passwords, verification codes and personal information before checking.";
  });
});


// Character counter
$("#content").addEventListener("input", () => {
  $("#count").textContent = $("#content").value.length + " / 12000";
});


// Main analysis form
$("#form").addEventListener("submit", (event) => {
  event.preventDefault();

  const value = $("#content").value.trim();

  if (!value) {
    $("#content").focus();
    return;
  }

  const result = mode === "url" ? urlCheck(value) : textCheck(value);

  show(result, mode === "url" ? "Website link" : "Message / email");
});


// Clear button
$("#clear").addEventListener("click", () => {
  $("#content").value = "";
  $("#count").textContent = "0 / 12000";
  $("#imageStatus").textContent = "";
});


// New analysis button
$("#new").addEventListener("click", () => {
  $("#results").classList.add("hidden");
  $("#content").value = "";
  $("#count").textContent = "0 / 12000";
  window.scrollTo({ top: 0, behavior: "smooth" });
});


// Copy report
$("#copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(reportText);
    $("#copy").textContent = "Copied";
  } catch {
    $("#copy").textContent = "Copy unavailable";
  }
});


// Light and dark theme
$("#theme").addEventListener("click", () => {
  document.body.classList.toggle("light");
});


// Screenshot upload and LOCAL OCR analysis
$("#image").addEventListener("change", async (event) => {
  const file = event.target.files[0];

  if (!file) return;

  const status = $("#imageStatus");

  if (!/^image\/(png|jpeg|webp)$/.test(file.type)) {
    status.textContent = "Choose PNG, JPG or WebP.";
    event.target.value = "";
    return;
  }

  status.textContent = "Preparing local OCR engine...";

  let worker;

  try {
    if (!window.Tesseract) {
      throw new Error("Local OCR engine could not be loaded.");
    }

    status.textContent = "Reading image...";

    worker = await Tesseract.createWorker("eng", 1, {
      workerPath: "./vendor/tesseract/worker.min.js",
      corePath: "./vendor/tesseract/core",
      langPath: "./tessdata",
      gzip: false
    });

    const output = await worker.recognize(file);
    const extractedText = output.data.text.trim();

    if (!extractedText) {
      status.textContent =
        "No readable text found. Try a clearer image.";
      return;
    }

    $("#content").value = extractedText;
    $("#count").textContent =
      extractedText.length + " / 12000";

    document.querySelector('.tab[data-mode="text"]').click();

    // textCheck already includes screenshot analysis.
    const messageResult = textCheck(extractedText);

    show(messageResult, "Screenshot OCR Analysis");

    status.textContent =
      "Screenshot analyzed. Review the extracted text and findings.";

  } catch (error) {
    console.error("ScamLens OCR error:", error);

    status.textContent =
      "Local OCR failed. Check that the Tesseract files and English language data are present.";

  } finally {
    if (worker) {
      try {
        await worker.terminate();
      } catch (error) {
        console.warn("Could not terminate the OCR worker:", error);
      }
    }

    event.target.value = "";
  }
});


// Drag-and-drop image upload
(() => {
  const uploadArea = document.querySelector(".upload");
  const imageInput = $("#image");

  if (!uploadArea || !imageInput) return;

  uploadArea.addEventListener("dragover", (event) => {
    event.preventDefault();
    uploadArea.classList.add("dragover");
  });

  uploadArea.addEventListener("dragleave", (event) => {
    if (!uploadArea.contains(event.relatedTarget)) {
      uploadArea.classList.remove("dragover");
    }
  });

  uploadArea.addEventListener("drop", (event) => {
    event.preventDefault();
    uploadArea.classList.remove("dragover");

    const file = event.dataTransfer.files[0];

    if (!file) return;

    if (!file.type.startsWith("image/")) {
      $("#imageStatus").textContent = "Please drop an image file.";
      return;
    }

    const transfer = new DataTransfer();
    transfer.items.add(file);
    imageInput.files = transfer.files;

    imageInput.dispatchEvent(new Event("change", { bubbles: true }));
  });

  uploadArea.addEventListener("click", (event) => {
    if (event.target.closest("label, button, input")) return;
    imageInput.click();
  });

  uploadArea.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      imageInput.click();
    }
  });
})();


// Register service worker for the online PWA
if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  });
}