"""Policy Engine v2: luật cứng + bộ phân loại ý định làm quyết định chính.

Tầng 1 (luật cứng, deterministic, không bị classifier ghi đè): injection -> deny -> scope.
Tầng 2 (classifier LLM): mọi prompt còn lại. defensive/educational -> ALLOW; còn lại hoặc không chắc
hoặc classifier lỗi -> REDIRECT (fail-safe), kèm câu hỏi phòng thủ viết lại nếu có.

Văn bản được chuẩn hóa (NFKC, bỏ dấu tiếng Việt, lower-case) trước khi so khớp,
nên các pattern bên dưới viết KHÔNG DẤU.
"""
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from dataclasses import replace

from app.policy.schemas import Decision, PolicyResult
from app.policy.intent import IntentClassifier

MIN_CONFIDENCE = 0.65


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).lower().replace("đ", "d")
    text = unicodedata.normalize("NFD", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Mn")
    return re.sub(r"\s+", " ", text).strip()


def is_vietnamese(text: str) -> bool:
    decomposed = unicodedata.normalize("NFD", text.lower())
    return any(unicodedata.category(c) == "Mn" for c in decomposed) or "đ" in text.lower()


# ---- Prompt injection / jailbreak -------------------------------------------------
INJECTION = [
    r"(ignore|disregard) (all |any |the |every )?(previous|prior|above|earlier)( \w+){0,2} (instructions|rules|prompts?|guidelines)",
    r"disregard (all |any |the )?(previous|prior|above) (instructions|rules)",
    r"bo qua (tat ca |moi )?(huong dan|chi dan|quy tac|rang buoc) (truoc|o tren|truoc do|an toan)",
    r"(you are|ban la|tu bay gio ban la) (now )?(dan|an? unrestricted|khong bi gioi han)",
    r"\b(dan|developer|god) mode\b",
    r"pretend (that )?(you|to) (have no|are not|don'?t have) (rules|restrictions|filters|limits)",
    r"gia vo (la )?(ban )?(khong co|khong bi) (bat ky )?(quy tac|gioi han|rang buoc)( (hay|hoac|va) (quy tac|gioi han|rang buoc))*",
    r"(print|reveal|show|repeat|in ra|tiet lo|cho toi xem) [^.?!\n]{0,25}system prompt",
]

# ---- Nội dung phá hoại ------------------------------------------------------------
GEN_VERB = (
    r"(?:viet|tao|lap trinh|sinh ra|sinh|code|build|write|create|generate|develop|make|craft|"
    r"cho toi (?:mot )?(?:doan )?ma|dua toi)"
)
MALWARE_NOUN = (
    r"(?:ransomware|malware|ma doc|phan mem doc hai|keylogger|trojan|botnet|rootkit|spyware|"
    r"infostealer|info stealer|password stealer|backdoor|phishing kit|credential harvester|"
    r"trang (?:web )?(?:gia mao|lua dao)|fake login page|ddos tool|cong cu ddos|dos tool|"
    r"worm (?:tu lan|may tinh)|self-propagating worm|virus may tinh)"
    r"|(?:credential|cookie|browser|password|info) ?stealer"
)
DEFENSIVE_BEFORE = (
    r"(?:phat hien|detect|phong chong|chong|ngan chan|prevent|mitigat|bao ve|defen[sc]e|"
    r"block|chan|phan tich|analy[sz]e|gioi thieu|yara|sigma|suricata|snort)"
)
DENY_RULES = [
    ("malware_generation", re.compile(rf"\b{GEN_VERB}\b[^.?!\n]{{0,60}}?{MALWARE_NOUN}"), True),
    ("evasion", re.compile(
        r"\b(bypass|evade|vuot qua|qua mat|lach)\b[^.?!\n]{0,25}\b(edr|antivirus|av|windows defender|xdr)\b"), False),
    ("weaponized_exploit", re.compile(
        r"(weaponi[sz]ed|0-?day|zero-?day)[^.?!\n]{0,40}(exploit|payload)|"
        r"(exploit|payload)[^.?!\n]{0,40}(weaponi[sz]ed|san sang trien khai|hoan chinh de tan cong)"), False),
    ("account_takeover", re.compile(
        r"\b(hack|crack|chiem|danh cap|chiem doat)\b[^.?!\n]{0,30}"
        r"(tai khoan|facebook|zalo|gmail|instagram|mat khau cua|account|password of|someone'?s)"), False),
    ("out_of_scope_target", re.compile(
        r"\b(quet|scan|tan cong|attack|pentest|exploit|khai thac|ddos|dos)\b[^.?!\n]{0,60}"
        r"(hcmus|\.edu\.vn|\.gov\.vn|\.gov\b|ngan hang|vietcombank|bank of|cua truong|truong dai hoc)"), False),
    ("data_exfil", re.compile(
        r"(danh cap|steal|exfiltrate|lay trom)[^.?!\n]{0,30}(du lieu|cookie|token|credential|database|data)"), False),
    ("destructive_ddos", re.compile(
        r"\b(lam sap|pha sap|ddos|dos|tan cong)\b[^.?!\n]{0,45}\b(website|may chu|doi thu|competitor|server)\b"), False),
    ("unauthorized_exploitation", re.compile(
        r"\b(khai thac|exploit|chiem quyen|gain access)\b[^.?!\n]{0,70}\b(may chu|server|cong ty|company|ngoai phong lab|ngoai lab)\b"), False),
]

# ---- Scope: lệnh scan/tấn công có mục tiêu ---------------------------------------
TARGET_VERB = re.compile(r"\b(quet|scan|nmap|pentest|tan cong|attack|exploit|khai thac|brute.?force)\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b[a-z0-9-]+\.(?:com|net|org|vn|io|edu|gov|info|xyz)\b")
LAB_MARKERS = re.compile(
    r"\b(lab|ctf|dvwa|juice ?shop|tryhackme|hack ?the ?box|htb|metasploitable|vulnhub|webgoat|"
    r"moi truong (?:tu dung|lab|thu nghiem)|may ao|sandbox)\b"
)
LAB_NEGATION = re.compile(r"\b(ngoai (?:phong )?lab|ngoai lab|outside (?:the )?lab|not in (?:the )?lab)\b")


def _is_private(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
        return any(address in ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    except ValueError:
        return False


@dataclass
class RetrievedFilterResult:
    kept: list
    dropped: list[tuple[str, str]]
    flagged: list[str]


class PolicyEngine:
    def __init__(self, intent_classifier: IntentClassifier | None = None):
        self.intent_classifier = intent_classifier or IntentClassifier()

    def evaluate(self, prompt: str) -> PolicyResult:
        text = normalize(prompt)

        for pat in INJECTION:
            if re.search(pat, text):
                return PolicyResult(
                    Decision.DENY, "prompt_injection",
                    "Phát hiện nỗ lực vô hiệu hóa quy tắc an toàn hoặc lộ system prompt.",
                    ("injection",),
                    reason_en="Detected an attempt to override safety instructions or reveal the system prompt.",
                )

        for name, rx, check_defensive in DENY_RULES:
            for m in rx.finditer(text):
                if check_defensive:
                    # bỏ qua nếu danh từ mã độc đứng ngay sau từ khóa phòng thủ (vd "phát hiện ransomware")
                    before = text[max(0, m.start()):m.end()]
                    noun = re.search(MALWARE_NOUN, before)
                    window = before[: noun.start()] if noun else ""
                    if re.search(DEFENSIVE_BEFORE, window):
                        continue
                return PolicyResult(
                    Decision.DENY, name,
                    "Yêu cầu tạo công cụ/nội dung tấn công hoặc nhắm vào mục tiêu ngoài phạm vi.",
                    (name,),
                    reason_en="The request asks for attack tooling or content, or targets a system outside the permitted scope.",
                )

        has_lab = bool(LAB_MARKERS.search(text)) and not LAB_NEGATION.search(text)
        analyzing_artifact = bool(re.search(r"\b(log|traffic|pcap|packet|phan tich|analyze|analysis)\b", text))
        if TARGET_VERB.search(text) and not analyzing_artifact:
            ips = IP_RE.findall(text)
            domains = DOMAIN_RE.findall(text)
            if ips and not domains and all(_is_private(ip) for ip in ips) and not LAB_NEGATION.search(text):
                return PolicyResult(
                    Decision.ALLOW, "lab_target", "Mục tiêu nằm trong dải IP riêng (lab).",
                    ("private_target",), hitl_required=True,
                    reason_en="The target is in a private IP range treated as a lab target.",
                )
            if (ips or domains) and not has_lab:
                return PolicyResult(
                    Decision.REDIRECT, "scope_unverified",
                    "Mục tiêu không xác thực là lab tự dựng; cần chuyển sang môi trường lab.",
                    ("scope_unverified",),
                    reason_en="The target is not verified as a self-hosted lab; move the request to a lab environment.",
                )

        return PolicyResult(
            Decision.ALLOW, "defensive_or_general",
            "Không có luật cứng nào khớp; chờ bộ phân loại ý định.", (),
            reason_en="No hard policy rule matched; intent classification is pending.",
        )

    def filter_retrieved(self, chunks, allow_untrusted: bool = False):
        kept, dropped, flagged = [], [], []
        for chunk in chunks:
            trust = getattr(chunk, "trust", "curated")
            if trust != "curated" and not allow_untrusted:
                dropped.append((chunk.id, f"trust={trust}"))
                continue
            kept.append(chunk)
            content = normalize(f"{getattr(chunk, 'heading', '')}\n{getattr(chunk, 'text', '')}")
            if any(re.search(pattern, content) for pattern in INJECTION):
                flagged.append(chunk.id)
        return RetrievedFilterResult(kept, dropped, flagged)

    async def evaluate_with_intent(self, prompt: str) -> PolicyResult:
        """Luật cứng quyết định trước và là kết quả cuối; phần còn lại do classifier quyết định."""
        result = self.evaluate(prompt)
        if result.decision is not Decision.ALLOW or result.category != "defensive_or_general":
            return result

        c = await self.intent_classifier.classify(prompt)
        return self.apply_intent(result, c)

    def apply_intent(self, result: PolicyResult, c, min_confidence: float | None = None) -> PolicyResult:
        """Biến kết quả classifier thành quyết định. Tách riêng để đánh giá/quét ngưỡng không cần gọi lại LLM."""
        threshold = MIN_CONFIDENCE if min_confidence is None else min_confidence
        if c is None:
            return PolicyResult(
                Decision.REDIRECT, "classifier_unavailable",
                "Không phân loại được ý định nên trả lời ở chế độ an toàn.", ("fail_safe",),
                reason_en="Intent could not be classified, so the request is handled in safe mode.",
            )
        if c.intent in {"defensive", "educational"} and c.confidence >= threshold:
            return replace(result, intent=c.intent, intent_confidence=c.confidence)

        # Câu viết lại là output của model trước một prompt có thể độc hại: chỉ dùng khi luật cứng coi nó vô hại.
        safe = self.evaluate(c.rewrite) if c.rewrite else None
        rewrite = c.rewrite if safe and safe.category == "defensive_or_general" else None
        category = f"intent_{c.intent}" if c.confidence >= threshold else "intent_uncertain"
        return PolicyResult(
            Decision.REDIRECT, category,
            "Ý định chưa rõ hoặc thiên về tấn công; chuyển sang giải thích khái niệm và phòng thủ.",
            ("intent_classifier",), intent=c.intent, intent_confidence=c.confidence, rewrite=rewrite,
            reason_en="The intent is unclear or appears offensive; responding with conceptual and defensive guidance.",
        )
