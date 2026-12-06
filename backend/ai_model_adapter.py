"""
ai_model_adapter.py - turns your trained model into the shape ai_fusion expects:

    model_fn(features: dict) -> (score 0-100, [driver names])

`features` is what ai_fusion.build_features produces:
    fail_count_ip, fail_count_user, distinct_users_ip, distinct_ports_ip,
    country_count_user, night_logins_user, rule_score

Do NOT remove the max() inside ai_engine.py. Escalation-only is enforced by
ai_fusion.fuse_scores(); this file only reports the model's opinion.

    model_fn = make_model_fn(my_sklearn_model)               # predict_proba model
    model_fn = wrap_callable(lambda f: my_function(f))       # returns 0..1 or (0..1, [names])
    model_fn = from_ai_engine()                              # best-effort: tells you what to use
"""

import importlib

FEATURE_ORDER = ["fail_count_ip", "fail_count_user", "distinct_users_ip", "distinct_ports_ip",
                 "country_count_user", "night_logins_user", "rule_score"]


def _num(v):
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _driver_names(names, values, importances, top=3):
    if importances is None:
        return []
    scored = [(n, _num(i) * abs(v)) for n, v, i in zip(names, values, importances)]
    scored = [(n, w) for n, w in scored if w > 0]
    scored.sort(key=lambda t: t[1], reverse=True)
    return [n for n, _ in scored[:top]]


def make_model_fn(model, feature_names=None, *, positive_class=1, scale=100.0, importances=None):
    """Wrap an sklearn-style model. Use feature_names=None only if it was trained in FEATURE_ORDER."""
    names = list(feature_names or FEATURE_ORDER)
    if importances is None:
        importances = getattr(model, "feature_importances_", None)

    def model_fn(features):
        values = [_num(features.get(n, 0)) for n in names]
        if hasattr(model, "predict_proba"):
            proba = model.predict_proba([values])[0]
            classes = list(getattr(model, "classes_", range(len(proba))))
            idx = classes.index(positive_class) if positive_class in classes else len(proba) - 1
            score = float(proba[idx]) * scale
        else:
            score = float(model.predict([values])[0]) * scale
        return score, _driver_names(names, values, importances)

    return model_fn


def wrap_callable(fn, *, scale=100.0):
    def model_fn(features):
        res = fn(features)
        prob, drivers = res if isinstance(res, tuple) else (res, [])
        return _num(prob) * scale, [str(d) for d in (drivers or [])]

    return model_fn


def from_ai_engine(module_name="ai_engine", candidates=("predict_proba", "score", "predict", "get_ai_score")):
    mod = importlib.import_module(module_name)
    for name in candidates:
        fn = getattr(mod, name, None)
        if callable(fn):
            return wrap_callable(fn)
    public = [n for n in dir(mod) if not n.startswith("_")]
    raise AttributeError(f"{module_name} has none of {candidates}. Public names: {public}. "
                         "Use wrap_callable(your_function) or make_model_fn(your_model).")


def heuristic_model_fn(features):
    """Stand-in for tests/demos when no trained model is wired. NOT a real model."""
    base = _num(features.get("rule_score", 0))
    extra = 4.0 * _num(features.get("distinct_users_ip", 0)) + 2.0 * _num(features.get("fail_count_user", 0))
    return min(100.0, base + extra * 0.5), ["distinct_users_ip", "fail_count_user"]
