// Lightweight, frontend-only phishing detector used by Scan + Realtime pages.

export function localPhishingDetect({ sender = "", subject = "", body = "", urls = [] }) {
  const text = `${subject}\n${body}`.toLowerCase();
  const reasons = [];
  let score = 0;

  const add = (points, reason) => {
    score += points;
    reasons.push(reason);
  };

  const keywordGroups = [
    {
      weight: 0.2,
      patterns: [
        "verify your account",
        "account has been limited",
        "suspended",
        "unusual activity",
        "login from new device",
      ],
      label: "Account security scare language detected.",
    },
    {
      weight: 0.18,
      patterns: [
        "confirm your password",
        "update your billing",
        "re-enter your credentials",
        "payment declined",
        "bank transfer",
      ],
      label: "Credential / payment request language detected.",
    },
    {
      weight: 0.16,
      patterns: [
        "urgent",
        "immediately",
        "24 hours",
        "last warning",
        "final notice",
      ],
      label: "Strong urgency language detected.",
    },
    {
      weight: 0.14,
      patterns: [
        "order delayed",
        "confirm your shipping",
        "track your package",
        "delivery update",
        "shipping details",
      ],
      label: "Delivery/order action bait language detected.",
    },
  ];

  keywordGroups.forEach(group => {
    const hit = group.patterns.some(p => text.includes(p));
    if (hit) add(group.weight, group.label);
  });

  const senderDomain = (() => {
    const m = sender.match(/@([^>]+)>?$/);
    return m ? m[1].toLowerCase().trim() : "";
  })();

  const parsedUrls = (urls || []).map(u => String(u).trim()).filter(Boolean);

  if (parsedUrls.length > 0) {
    add(0.05, "Email contains clickable links.");
  }

  const suspiciousTlds = [".ru", ".cn", ".zip", ".xyz", ".top"];

  parsedUrls.forEach(u => {
    try {
      const url = new URL(u.startsWith("http") ? u : `http://${u}`);
      const host = url.hostname.toLowerCase();

      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        add(0.15, `URL uses raw IP address: ${host}`);
      }

      if (suspiciousTlds.some(tld => host.endsWith(tld))) {
        add(0.12, `URL uses less common TLD: ${host}`);
      }

      if (/(login|signin|verify|secure|update)/i.test(url.pathname)) {
        add(0.12, `Login / verification path detected: ${url.pathname}`);
      }

      if (senderDomain) {
        const rootSender = senderDomain.split(".").slice(-2).join(".");
        const rootUrl = host.split(".").slice(-2).join(".");
        if (rootSender && rootUrl && rootSender !== rootUrl) {
          add(
            0.18,
            `Sender domain (${senderDomain}) does not match link domain (${host}).`,
          );
        }
      }
    } catch {
      // ignore bad URL
    }
  });

  let confidence = Math.min(1, Math.max(0, score));

  if (!subject && !body && parsedUrls.length === 0) {
    confidence = 0;
    reasons.push("No content supplied to analyse.");
  }

  // Lower threshold a bit so domain mismatch + suspicious link patterns are flagged.
  const prediction = confidence >= 0.4 ? "phishing" : "legitimate";

  if (reasons.length === 0) {
    reasons.push("No strong phishing patterns detected.");
  }

  return {
    prediction,
    confidence,
    reasons,
  };
}
