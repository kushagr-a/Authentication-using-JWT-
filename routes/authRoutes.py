from fastapi import APIRouter, Depends, HTTPException, Response
from sqlmodel import Session

import auth
from database import get_session
from middleware.verifyUser import verify_user
from models import User
import models
import schemas

auth_router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)


# Register endpoint
@auth_router.post("/register")
def register(
    user: schemas.UserCreate,
    session: Session = Depends(get_session)
):
    try:
        # Check if the user already exixts
        existing_user = session.query(User).filter(
            User.email == user.email
            ).first()
        
        if existing_user:
            raise HTTPException(
                status_code=400, 
                detail="Email already registered"
                )

        # password hashing
        hashed_password = auth.hash_password(user.password)

        # Create a new user instance
        new_user = User(
            email = user.email,
            hashed_password = hashed_password
        )

        # Add the new user to the session and commit
        session.add(new_user)
        session.commit()
        session.refresh(new_user)

        return {
            "message": "User registered successfully",
            "user": new_user
        }
    except Exception as e:
        print(f"Error during registration: {e}")

        session.rollback()
        raise HTTPException(
            status_code=500, 
            detail="Internal Server Error"
        )

# Login endpoint
@auth_router.post("/login")
def login(
    user: schemas.UserLogin,
    response: Response,
    session: Session = Depends(get_session)
):
    try:
        # Check if the user exits
        existing_db_user = session.query(User).filter(
            User.email == user.email
            ).first() # first() returns the first result of the query or None if no results are found

        # Check if the user exists
        if not existing_db_user:
            raise HTTPException(
                status_code = 401,
                detail = "Invalid email or password"
            )

        # Password verification
        if not auth.verify_password(
            user.password,
            existing_db_user.hashed_password
        ):
            raise HTTPException(
                status_code = 401,
                detail = "Invalid email or password"
            )

        # Generate JWT token
        access_token = auth.create_access_token(
            {
                "sub": str(existing_db_user.id),
            }
        )

        # Set the JWT token in the response cookies 
        response.set_cookie(
            key = "access_token",
            value = access_token,
            httponly = True,
            secure = True,  # Set to True in production for HTTPS
            samesite = "strict", # Set to "strict" to prevent CSRF attacks
            max_age = 30 * 60, # 30 minutes in seconds
            path = "/" # Set the cookie to be accessible for the entire domain
        )

        # Return a success message along with the user details
        return {
            "message": "Login sucessful",
            "user": {
                "id": existing_db_user.id,
                "email": existing_db_user.email
            }
        }

    except Exception as e:
        print(f"Error during login: {e}")

        session.rollback() # Rollback the session in case of an error to avoid leaving the session in an inconsistent state
        raise HTTPException(
            status_code=500, 
            detail="Internal Server Error"
        )


# Protected endpoint to get the current user
@auth_router.get("/profile")
def get_profile(
    current_user: models.User = Depends(verify_user)
):
    try:
        # Return the current user's profile information
        
        return {
            "message": "welcome to your profile!",
            "user": {
                "id": current_user.id, # Return the current user's ID
                "email": current_user.email # Return the current user's email
            }
        }

    except Exception as e:
        print(f"Error fetching profile: {e}")

        raise HTTPException(
            status_code=500, 
            detail="Internal Server Error"
        )


# logout endpoint
@auth_router.post("/logout")
def logout(response: Response):

    try:
        # Clear the JWT toekn cokkie by setting it to an empty string and expiring it immediately
        response.delete_cookie(
            key = "access_token",
            path = "/",
            httponly = True,
            samesite = "lax", # Set to "lax" to allow the cookie to be sent with top-level navigations and GET requests initiated by third-party websites
        )

        return {
            "message": "Logged out successfully"
        }

    except Exception as e:
        print(f"Error during logout: {e}")

        raise HTTPException(
            status_code=500, 
            detail="Internal Server Error"
        )