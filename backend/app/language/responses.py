"""Short, task-centric user-facing text in Hindi, English and Hinglish."""

from __future__ import annotations

TEMPLATES: dict[str, dict[str, str]] = {
    "en": {
        "clarify": "Please confirm the {what}.",
        "confirm": "Confirm: {summary}? Reply yes or no.",
        "suggestion": "Suggestion (not done yet): {summary}. Accept, dismiss or later?",
        "prepared": "Prepared. Authorization is still required.",
        "submitted": "Sent for authorization and execution. Not completed yet.",
        "verified": "Completed and verified.",
        "unverified": "I could not verify the result. Do not assume it is done.",
        "paused": "Paused: unsafe content was found and isolated.",
        "rejected": "I can't proceed with this request.",
        "unavailable": "A required check is unavailable. Nothing was done.",
        "cancelled": "Stopped. Nothing was done.",
        "nothing": "There is nothing to do.",
    },
    "hi-Latn": {
        "clarify": "Please {what} confirm kijiye.",
        "confirm": "Confirm karein: {summary}? Haan ya nahi.",
        "suggestion": "Suggestion (abhi kiya nahi hai): {summary}. Accept, dismiss ya baad mein?",
        "prepared": "Task tayyar hai. Authorization abhi baaki hai.",
        "submitted": "Authorization aur execution ke liye bhej diya hai. Abhi complete nahi hua.",
        "verified": "Complete ho gaya aur verify ho gaya.",
        "unverified": "Result verify nahi ho paya. Ise complete na maanein.",
        "paused": "Roka gaya hai: unsafe content mila aur alag kar diya gaya.",
        "rejected": "Is request par aage nahi badh sakte.",
        "unavailable": "Zaroori check abhi available nahi hai. Kuch nahi kiya gaya.",
        "cancelled": "Rok diya. Kuch nahi kiya gaya.",
        "nothing": "Karne ke liye kuch nahi hai.",
    },
    "hi": {
        "clarify": "कृपया {what} की पुष्टि करें।",
        "confirm": "पुष्टि करें: {summary}? हाँ या नहीं।",
        "suggestion": "सुझाव (अभी किया नहीं गया): {summary}। स्वीकार, खारिज या बाद में?",
        "prepared": "कार्य तैयार है। अनुमति अभी बाकी है।",
        "submitted": "अनुमति और निष्पादन के लिए भेज दिया है। अभी पूरा नहीं हुआ।",
        "verified": "पूरा हो गया और सत्यापित है।",
        "unverified": "परिणाम सत्यापित नहीं हो सका। इसे पूरा न मानें।",
        "paused": "रोका गया है: असुरक्षित सामग्री मिली और अलग कर दी गई।",
        "rejected": "इस अनुरोध पर आगे नहीं बढ़ सकते।",
        "unavailable": "ज़रूरी जाँच उपलब्ध नहीं है। कुछ नहीं किया गया।",
        "cancelled": "रोक दिया। कुछ नहीं किया गया।",
        "nothing": "करने के लिए कुछ नहीं है।",
    },
}


def render(key: str, language: str, **values: str) -> str:
    return TEMPLATES.get(language, TEMPLATES["en"])[key].format(**values)
