# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from pydantic import BaseModel, Field

class LoginRequest(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(max_length=200)
    code: str | None = Field(default=None, max_length=40)      # authenticator or recovery code

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
