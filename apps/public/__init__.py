# The route modules are imported for their decorators, which register on the shared blueprint.
from apps.public import (  # noqa: F401
    anchor_routes,
    charts_api,
    evidence_routes,
    feeds,
    status_api,
)
from apps.public.routes import blueprint

__all__ = ["blueprint"]
