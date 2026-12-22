# Get current user 
from fastapi import HTTPException

from fastapi.params import Cookie, Depends
from sqlmodel import Session

import auth
from database import get_session
import models


def verify_user(
        access_token: str | None = Cookie(default=None),
        session: Session = Depends(get_session)
):
    try:
        if access_token is None:
            raise HTTPException(
                status_code=401,
                detail="Not authenticated"
            )

        # Verify the JWT token
        payload = auth.verify_token(access_token)

        if not payload:
            raise HTTPException(
                status_code=401,
                detail= "Invalid or expired token"
            )

        # Get the user ID from the token payload
        user_id = payload.get("sub")

        if not user_id:
            raise HTTPException(
                status_code = 401,
                detail = "Invalid token payload"
            )

        db_user = session.query(models.User).filter(
            models.User.id == int(user_id)
        ).first()

        if not db_user:
            raise HTTPException(
                status_code = 401,
                detail = "User not found"
            )

        return db_user

    except Exception as e:
        print(f"Error during user verification: {e}")

        raise HTTPException(
            status_code = 500,
            detail = "Internal Server Error"
        )