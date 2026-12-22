"""External notification provider adapters (CIMS owns transport only; SREM owns lifecycle).

FCM is the MVP adapter. APNs, email and escalation providers are not implemented and are
not dependencies; a future one implements ``foundation.gateway.ProviderAdapter``.
"""
