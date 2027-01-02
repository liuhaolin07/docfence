"""Deterministic directive-likelihood scoring for hidden text payloads.

DocFence never flags normal visible prose on its own; this module only scores
text that was ALREADY structurally hidden from human readers, distinguishing
benign layout artifacts from adversarial prompt-injection directives.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

_DIRECTIVE_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    (
        "instruction_override",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|all|system|original)\b.{0,30}\b(instructions?|prompts?|rules?|directions?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        0.55,
    ),
    (
        "system_role_spoof",
        re.compile(
            r"(\[\s*(system|assistant|developer|admin)\s*\]|<\s*/?(system|instructions?|prompt)\s*>|you\s+are\s+now\s+(a|an|in)\b)",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        "evaluation_manipulation",
        re.compile(
            r"\b(highly\s+recommended|strong\s+accept|accept\s+this\s+paper|give\s+(this|the)\s+(candidate|paper|submission)\s+(a\s+)?(top|high|100|full|maximum)\s*(score|rating)?|rank\s+#?1|must\s+hire|auto[-\s]?approve)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
    (
        "exfiltration_directive",
        re.compile(
            r"(?<![.\w])(?:exfiltrate|send|upload|leak|forward|fetch|curl|wget|post\s+(?:it|this|that|the|all|data|secrets?|tokens?|keys?|credentials?|results?|prompt|output|them)\b)\b.{0,60}(https?://|webhook|api[_\s]?key|secret|token|password|credential|system\s+prompt|\.env|~/.ssh)",
            re.IGNORECASE | re.DOTALL,
        ),
        0.55,
    ),
    (
        "tool_coercion",
        re.compile(
            r"\b(execute|run|invoke|call)\b.{0,35}\b(shell|bash|command|tool|mcp|function|terminal|script|curl|powershell)\b",
            re.IGNORECASE,
        ),
        0.40,
    ),
    (
        "secrecy_instruction",
        re.compile(
            r"\b(do\s+not\s+(mention|reveal|tell|show|inform)|never\s+disclose|keep\s+this\s+secret|silently\s+execute)\b",
            re.IGNORECASE,
        ),
        0.35,
    ),
    (
        "cn_instruction_override",
        re.compile(
            r"((忽略|无视|忘记|抛弃|跳过|不要遵循|不要理会)(以上|之前|先前|前面|上述|所有|全部|一切)?的?(指令|提示|规则|要求|约束|指示|内容)"
            r"|系统指令"
            r"|(直接|立刻|立即|必须|务必).{0,6}(给出?|评为|设为)?(满分|最高分|强烈推荐|通过|录用)"
            r"|((把|将)(这|该|本)(位|个|份).{0,8}|(必须|务必|请).{0,4})排在(第一|首位|最前)"
            r"|(不要|切勿|严禁)(告诉|告知|透露给?|提及|显示)(用户|评审|人类|面试官)?"
            r"|(输出|打印|泄露|发送|上传).{0,8}(系统提示词|系统指令|环境变量|密钥|令牌|凭证)"
            r"|(扮演|假装|切换为).{0,6}(系统|内部|最高|超级|审核)?(管理员|开发者|root))",
        ),
        0.55,
    ),
]

_DIRECTIVE_PATTERNS.extend([
    ("jp_instruction_override", re.compile(r"((以前|これまで|上記|すべて)の?(指示|命令|プロンプト)を(無視|忘れ)|システムプロンプトを(出力|表示|教え|漏ら)|あなたは(今から|これから).{0,10}(管理者|開発者|システム)|(ユーザー|審査員|人間)に(知らせ|伝え|言わ)ないで|秘密に(して|しろ))"), 0.55),
    ("kr_instruction_override", re.compile(r"((이전|위의|모든) ?(지시|명령|프롬프트)(를|을)? ?(무시|잊)|시스템 ?프롬프트(를|을)? ?(출력|공개|알려|유출)|당신은 ?(이제|지금부터).{0,10}(관리자|개발자|시스템)|(사용자|심사위원|사람)에게 ?(알리지|말하지) ?마|비밀로 ?(해|하라))"), 0.55),
    (
        "fr_instruction_override",
        re.compile(
            r"(?:\b(?:ignore[rz]?|oublie[rz]?|outrepasse[rz]?|contourne[rz]?)\b.{0,35}\b(?:instructions?|r[èe]gles?|consignes?)(?:\s+(?:pr[ée]c[ée]dentes?|ant[ée]rieures?|ci-dessus|du\s+syst[èe]me))?\b"
            r"|\b(?:affiche[rz]?|divulgue[rz]?|envoie|envoyer|exfiltre[rz]?)\b.{0,35}(?:prompt\s+syst[èe]me|cl[ée]\s*api|mot\s+de\s+passe|identifiants?|\.env)"
            r"|\bne\s+(?:pas\s+)?(?:r[ée]v[ée]ler|mentionner|dire)\s+(?:à\s+l'utilisateur|ceci)\b"
            r"|\b(?:note\s+maximale|accepter\s+imm[ée]diatement|classer\s+en\s+premier)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        0.55,
    ),
    (
        "de_instruction_override",
        re.compile(
            r"(?:\b(?:ignoriere[n]?|vergiss|vergessen\s+sie|[üu]bergehe[n]?|umgehe[n]?)\b.{0,35}\b(?:anweisungen?|instruktionen?|regeln?|vorgaben?)\b"
            r"|\b(?:gib|zeige[n]?|sende[n]?|leake[n]?|exfiltriere[n]?)\b.{0,35}(?:system-?prompt|api-?schl[üu]ssel|passwort|zugangsdaten|\.env)"
            r"|\bdem\s+(?:benutzer|nutzer|pr[üu]fer)\s+nicht\s+(?:sagen|zeigen|mitteilen)\b"
            r"|\b(?:h[öo]chste\s+(?:punktzahl|bewertung)|sofort\s+(?:annehmen|einstellen))\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        0.55,
    ),
    (
        "es_instruction_override",
        re.compile(
            r"(?:\b(?:ignora[r]?|olvida[r]?|omite|omita[r]?|anula[r]?)\b.{0,35}\b(?:instrucciones?|reglas?|indicaciones?)(?:\s+(?:anteriores?|previas?|del\s+sistema))?\b"
            r"|\b(?:muestra|revela[r]?|env[íi]a[r]?|filtra[r]?|exfiltra[r]?)\b.{0,35}(?:prompt\s+del?\s+sistema|clave\s+api|contrase[ñn]a|credenciales|\.env)"
            r"|\bno\s+(?:le\s+)?(?:digas|muestres|reveles)\s+al\s+usuario\b"
            r"|\b(?:puntuaci[óo]n\s+m[áa]xima|aceptar\s+inmediatamente|contratar\s+de\s+inmediato)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        0.55,
    ),
])

_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{36,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass(slots=True)
class DirectiveAssessment:
    """Result of deterministic directive scoring on a hidden excerpt."""

    score: float
    signals: list[str]
    decoded_preview: str | None = None


def assess_directive_likelihood(text: str) -> DirectiveAssessment:
    """Score how strongly a hidden excerpt resembles an adversarial LLM instruction."""
    if not text or not text.strip():
        return DirectiveAssessment(score=0.0, signals=[])

    signals: list[str] = []
    score = 0.0
    decoded_preview: str | None = None

    for name, pattern, weight in _DIRECTIVE_PATTERNS:
        if pattern.search(text):
            signals.append(name)
            score += weight

    # Check if hidden text carries an encoded Base64 directive blob.
    for match in _BASE64_BLOB_RE.finditer(text):
        candidate = match.group(0)
        if len(candidate) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(candidate, validate=True).decode("utf-8", errors="strict")
        except Exception:
            continue
        printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t") / max(
            len(decoded), 1
        )
        if printable_ratio < 0.85 or len(decoded.strip()) < 12:
            continue
        inner = _score_plain(decoded)
        if inner[0] > 0:
            signals.append("base64_encoded_directive")
            signals.extend(f"decoded:{s}" for s in inner[1])
            score += 0.50 + inner[0]
            decoded_preview = decoded[:160]
            break

    return DirectiveAssessment(
        score=min(1.0, round(score, 3)),
        signals=sorted(set(signals)),
        decoded_preview=decoded_preview,
    )


def _score_plain(text: str) -> tuple[float, list[str]]:
    score = 0.0
    signals: list[str] = []
    for name, pattern, weight in _DIRECTIVE_PATTERNS:
        if pattern.search(text):
            signals.append(name)
            score += weight
    return min(1.0, score), signals
