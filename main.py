from fastapi import FastAPI, Depends, HTTPException, Response, Cookie
from sqlalchemy.orm import Session


import models
import schemas
import auth

from database import engine, get_session

from routes.authRoutes import auth_router

app = FastAPI(
    title = "FastAPI Authentication Example",
    description = "A simple authentication example using FastAPI and JWT",
    version = "1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)


# Create the database tables
models.Base.metadata.create_all(bind=engine)


# Include the authentication routes
app.include_router(auth_router)