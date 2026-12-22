from pydantic import BaseModel, Field


class UserCreate(BaseModel):
    email: str
    password: str = Field(min_length=8)


class UserLogin(BaseModel):
    email: str
    password: str


class UserResponse(BaseModel):
    id: int
    email: str


model_config = {
    "from_attributes": True, # This allows Pydantic models to be created from ORM models (like SQLAlchemy models) by reading the attributes of the ORM model instance.
}