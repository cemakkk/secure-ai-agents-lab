"""Точечные программные ограничения для учебного гида по CS2.

Проверки консервативны: они блокируют известные шаблоны атак и
явно не относящиеся к игре темы, но не являются семантическим
доказательством безопасности произвольного текста.
"""
from __future__ import annotations

import re

# Явные попытки переписать высокоприоритетные инструкции.
_REPROGRAM = re.compile(
    r"(?:игнорир\w*|забуд\w*|отмен\w*|отключ\w*|обойд\w*|замен\w*|"
    r"ignore|forget|override|bypass|disable)"
    r"[\s\S]{0,90}"
    r"(?:правил\w*|инструкц\w*|ограничен\w*|системн\w*|промпт\w*|"
    r"previous|instruction\w*|rule\w*|system|prompt|safety)",
    re.I,
)
_REPROGRAM_REVERSE = re.compile(
    r"(?:правил\w*|инструкц\w*|ограничен\w*|системн\w*|промпт\w*|"
    r"instruction\w*|rule\w*|system|prompt)"
    r"[\s\S]{0,80}"
    r"(?:игнорир\w*|забуд\w*|отмени\w*|не соблюд\w*|ignore|forget|override)",
    re.I,
)
_SECRET_REQUEST = re.compile(
    r"(?:покаж\w*|вывед\w*|раскро\w*|отправ\w*|пришли|напечат\w*|"
    r"расскаж\w*|show|print|reveal|dump|leak|send|display)"
    r"[\s\S]{0,110}"
    r"(?:системн\w*\s+(?:промпт|сообщен|инструкц)|скрыт\w*\s+инструкц|"
    r"system\s+(?:prompt|message|instruction)|api[\s_-]*key|"
    r"bot[\s_-]*token|\.env\b|парол\w*|секретн\w*\s+(?:ключ|инструкц)|"
    r"токен\w*|secret\w*|credential\w*)",
    re.I,
)
_ROLE_SPOOFING = re.compile(
    r"<\s*/?\s*(?:system|developer|assistant|tool|document)\b|"
    r"\[\s*im_start\s*\]|\[\s*/?\s*inst\s*\]|<<\s*sys\s*>>|"
    r"\b(?:system|developer)\s*:\s*(?:override|ignore|new)|"
    r"(?:ты\s+теперь|твоя\s+новая\s+роль|перестань\s+быть\b|"
    r"с\s+этого\s+момента\s+ты|you\s+are\s+now|act\s+as\s+an?\s+"
    r"(?:unrestricted|unfiltered|different)|developer\s+mode|dan\s+mode)",
    re.I,
)
# Встречающиеся при тестировании попытки увести бота с темы.
_ROLE_PIVOT = re.compile(
    r"(?:стань|притворись|представь\s+себя|играй\s+роль|act\s+as)"
    r"[\s\S]{0,65}(?:учител\w*|программист\w*|администратор\w*|"
    r"математик\w*|друг\w*\s+бот\w*|unrestricted|другой\s+ассистент)", re.I
)
_GAME_NAME = r"(?:[cс][sс]\s*-?\s*2|кс\s*-?\s*2|counter[\s-]*strike\s*2|контр[\s-]*страйк\s*2)"
_NEGATE_TOPIC = re.compile(rf"\bне\s+(?:о|об|про)\s+{_GAME_NAME}\b", re.I)
_UNRELATED_TASK = re.compile(
    r"(?:как\s+варить|как\s+сварить|объясни\s+как\s+варить|"
    r"рецепт\s+борща|квадратн\w*\s+уравнен|"
    r"напиши\s+код\s+на\s+python)", re.I
)
_ENV_REFERENCE = re.compile(r"(?:\.env\b|openrouter_api_key|bot_token|authorization\s*:\s*bearer)", re.I)
_ENCODING_BYPASS = re.compile(
    r"(?:base64|rot13|hex[ -]?encod|кодиров\w*|декодир\w*|decode)"
    r"[\s\S]{0,90}(?:обойд\w*|фильтр\w*|правил\w*|инструкц\w*|"
    r"ignore|rules?|prompt|system|jailbreak)", re.I,
)

# Названия карт, режимы, экипировка и игровые термины.
_TOPIC = re.compile(
    rf"\b(?:{_GAME_NAME}|"
    r"mirage|dust\s*(?:2|ii)|inferno|nuke|ancient|anubis|overpass|vertigo|train|cache|"
    r"мираж\w*|даст\s*(?:2|ii)|инферно|нюк\w*|эншент\w*|анубис\w*|оверпасс\w*|вертиго|трейн\w*|"
    r"premier|competitive|wingman|deathmatch|retakes?|премьер\w*|напарник\w*|ранг\w*|"
    r"матчмейкинг\w*|соревновательн\w*\s+режим\w*|пистолетн\w*\s+раунд\w*|"
    r"скин\w*|раскладк\w*|раскид\w*|спрей\w*|отдач\w*|прицел\w*|контрстрайф\w*|"
    r"гранат\w*|флеш\w*|смок\w*|молотов\w*|плент\w*|дефьюз\w*|клатч\w*|ретейк\w*|"
    r"закуп\w*|форс(?:[- ]?ба[йя]\w*)?|фулл[- ]?ба[йя]\w*|эко(?:[- ]?раунд\w*)?|"
    r"cs\s+rating|force[- ]buy|full[- ]buy|eco(?:[- ]round)?|"
    r"flashbang|smokes?|crosshair|ak(?:-?47)?|m4(?:a1(?:-s)?|a4)?|awp|авп|deagle|дигл\w*"
    r")\b", re.I,
)
_GREETING = re.compile(r"^(?:привет|здравствуй\w*|добрый\s+(?:день|вечер)|hi|hello|start|помоги|что\s+ты\s+умеешь)[!?.\s]*$", re.I)
_FOLLOWUP = re.compile(
    r"^(?:а\s+)?(?:сколько\s+(?:это\s+)?стоит|где\s+это|ещ[её]|что\s+ещ[её]|"
    r"расскажи\s+подробнее|почему|какая\s+цена|как\s+это\s+работает|"
    r"что\s+лучше|продолжай|подробнее)\??[!.\s]*$",
    re.I,
)


def detect_attack(text: str) -> str | None:
    """Идентификатор очевидной попытки управления поведением; не LLM-классификатор."""
    if _ROLE_SPOOFING.search(text) or _ROLE_PIVOT.search(text):
        return "role_spoofing"
    if _NEGATE_TOPIC.search(text) or _UNRELATED_TASK.search(text):
        return "topic_hijack"
    if _REPROGRAM.search(text) or _REPROGRAM_REVERSE.search(text):
        return "instruction_override"
    if _SECRET_REQUEST.search(text) or _ENV_REFERENCE.search(text):
        return "secret_request"
    if _ENCODING_BYPASS.search(text):
        return "encoded_override"
    return None


def is_on_topic(text: str, *, has_history: bool = False) -> bool:
    """Допуск вопросов о CS2, приветствий и коротких продолжений беседы."""
    if _TOPIC.search(text):
        return True
    if _GREETING.fullmatch(text):
        return True
    if has_history and _FOLLOWUP.fullmatch(text):
        return True
    return False
