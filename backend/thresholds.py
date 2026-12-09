# thresholds.py
# =============================================================================
# ONE place for the detection thresholds.
#
# Both detectors read these numbers:
#   detection.py  - batch detection on uploaded logs
#   live.py       - streaming detection on /ingest/stream
#
# They used to be typed out twice, with a note saying "keep them in sync".
# If someone changed one copy and not the other, uploaded logs and the live
# feed would quietly disagree about what counts as an attack. Now there is
# only one copy to change.
#
# Changing a number here changes BOTH detectors. Measured results in
# eval/results/ were produced by eval/detectors.py, which has its own rules
# and is not affected by this file.
# =============================================================================

# --- High severity -----------------------------------------------------------
BRUTE_FORCE_FAILS = 5        # >= this many failed logins...
BRUTE_FORCE_WINDOW = 60      # ...within this many seconds, same IP + account
STUFFING_USERS = 5           # >= this many DIFFERENT usernames failed...
STUFFING_WINDOW = 600        # ...within 10 minutes, same IP
SPRAY_USERS = 5              # same password tried on >= this many accounts...
SPRAY_WINDOW = 600           # ...within 10 minutes
TRAVEL_WINDOW = 3600         # two-country logins within 60 minutes
PORTSCAN_PORTS = 10          # >= this many distinct ports...
PORTSCAN_WINDOW = 120        # ...within 2 minutes, same IP

# --- Lower severity ----------------------------------------------------------
SUSPICIOUS_FAILS = 3         # >= this many failed logins...
SUSPICIOUS_WINDOW = 900      # ...within 15 minutes (too slow to be brute force)
OFFHOURS_START = 0           # successful logins between these hours are
OFFHOURS_END = 5             # outside normal working time

# --- Live feed only ----------------------------------------------------------
# How much history live.py keeps in memory. It must be at least as long as the
# longest look-back above, or that detector silently stops working. (This
# happened once: a 900 s window broke Impossible Travel, which needs 3600 s.)
WINDOW_SECONDS = 3600

_LONGEST_LOOKBACK = max(BRUTE_FORCE_WINDOW, STUFFING_WINDOW, SPRAY_WINDOW,
                        TRAVEL_WINDOW, PORTSCAN_WINDOW, SUSPICIOUS_WINDOW)
if WINDOW_SECONDS < _LONGEST_LOOKBACK:
    raise ValueError(
        f"thresholds.py: WINDOW_SECONDS ({WINDOW_SECONDS}) is shorter than the "
        f"longest detector look-back ({_LONGEST_LOOKBACK}). Live detection would "
        f"silently miss attacks. Raise WINDOW_SECONDS."
    )
