from pydantic import BaseModel, ConfigDict


class ProblemDetail(BaseModel):
    """RFC 9457 Problem Details error response schema."""

    model_config = ConfigDict(from_attributes=True)

    type: str = "about:blank"
    title: str
    status: int
    detail: str
    instance: str | None = None
    request_id: str | None = None
