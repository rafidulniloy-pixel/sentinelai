"""
bangla_templates.py - Fixed Bangla explanations for each alert type.

Only these reviewed templates are shown. Nothing is generated at runtime,
so security advice can never be invented by the system.

IMPORTANT: have a Bangla speaker check every line before the demo or report.
"""

from typing import Optional

TEMPLATES = {
    "Brute Force": {
        "title": "ব্রুট ফোর্স আক্রমণ",
        "explain": "একটি আইপি ঠিকানা থেকে অল্প সময়ে বারবার ভুল পাসওয়ার্ড দিয়ে একই অ্যাকাউন্টে লগইন চেষ্টা করা হয়েছে।",
        "action": "এই আইপি ঠিকানা ব্লক করুন এবং অ্যাকাউন্টের পাসওয়ার্ড পরিবর্তন করুন।",
    },
    "Credential Stuffing": {
        "title": "ক্রেডেনশিয়াল স্টাফিং",
        "explain": "অন্য সেবা থেকে চুরি হওয়া অনেক ইউজারনেম ও পাসওয়ার্ডের জোড়া একসাথে পরীক্ষা করা হচ্ছে।",
        "action": "সংশ্লিষ্ট আইপি ব্লক করুন এবং প্রভাবিত অ্যাকাউন্টগুলোতে পাসওয়ার্ড রিসেট বাধ্যতামূলক করুন।",
    },
    "Password Spraying": {
        "title": "পাসওয়ার্ড স্প্রেয়িং",
        "explain": "অনেক অ্যাকাউন্টে একই সাধারণ পাসওয়ার্ড দিয়ে অল্প অল্প চেষ্টা করা হচ্ছে।",
        "action": "এই আইপি ব্লক করুন এবং দুর্বল পাসওয়ার্ড ব্যবহারকারীদের তালিকা যাচাই করুন।",
    },
    "Impossible Travel": {
        "title": "অসম্ভব ভ্রমণ",
        "explain": "একই অ্যাকাউন্ট খুব অল্প সময়ের ব্যবধানে দুটি দূরের দেশ থেকে লগইন করেছে।",
        "action": "অ্যাকাউন্টের মালিকের সাথে যোগাযোগ করুন এবং প্রয়োজনে সেশন বন্ধ করুন।",
    },
    "Port Scanning": {
        "title": "পোর্ট স্ক্যানিং",
        "explain": "একটি আইপি ঠিকানা অল্প সময়ে অনেক পোর্ট পরীক্ষা করেছে, যা সার্ভার খোঁজার চেষ্টা হতে পারে।",
        "action": "এই আইপি থেকে আসা সংযোগ সীমিত করুন এবং খোলা পোর্টগুলো যাচাই করুন।",
    },
    "Suspicious Failed Logins": {
        "title": "সন্দেহজনক ব্যর্থ লগইন",
        "explain": "একটি অ্যাকাউন্টে ধীরে ধীরে বারবার ব্যর্থ লগইন হয়েছে, যা দ্রুত আক্রমণের সীমার নিচে থাকে।",
        "action": "অ্যাকাউন্টের কার্যকলাপ পর্যালোচনা করুন এবং মালিককে জানান।",
    },
    "Off-Hours Login": {
        "title": "অফিস সময়ের বাইরে লগইন",
        "explain": "রাত ১২টা থেকে ভোর ৫টার মধ্যে সফল লগইন হয়েছে।",
        "action": "লগইনটি বৈধ কিনা যাচাই করুন।",
    },
    "Data Exfiltration": {
        "title": "অস্বাভাবিক ডেটা উত্তোলন",
        "explain": "একটি অ্যাকাউন্ট স্বাভাবিকের তুলনায় অনেক বেশি ডেটা নিয়েছে।",
        "action": "সাম্প্রতিক ডেটা অ্যাক্সেস পর্যালোচনা করুন এবং অস্বাভাবিক হলে অ্যাকাউন্ট স্থগিত করুন।",
    },
}

FALLBACK = {
    "title": "নিরাপত্তা সতর্কতা",
    "explain": "একটি সন্দেহজনক কার্যকলাপ শনাক্ত হয়েছে।",
    "action": "বিস্তারিত দেখে ব্যবস্থা নিন।",
}


def get_text(attack_type: str, lang: str = "en") -> Optional[dict]:
    """Return the Bangla text for an attack type, or None when lang is 'en'."""
    if lang != "bn":
        return None
    return TEMPLATES.get(attack_type, FALLBACK)


def localise_alert(alert: dict, lang: str = "en") -> dict:
    """Return a copy of the alert with Bangla fields added when lang is 'bn'."""
    out = dict(alert)
    bn = get_text(alert.get("attack_type", ""), lang)
    if bn:
        out["title_bn"] = bn["title"]
        out["explain_bn"] = bn["explain"]
        out["action_bn"] = bn["action"]
    return out
