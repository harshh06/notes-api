import os

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends, status
from pydantic import BaseModel
from pwdlib import PasswordHash
from fastapi.security.oauth2 import OAuth2PasswordRequestForm, OAuth2PasswordBearer
from typing import Annotated
from datetime import timedelta, UTC, datetime
from jwt.exceptions import InvalidTokenError
import jwt
load_dotenv()
SECRET_KEY = os.environ["SECRET_KEY"]
ALGORITHM = 'HS256'
ACCESS_TOKEN_EXPIRE_MINUTES = 30

app = FastAPI()

oauth2_scheme = OAuth2PasswordBearer(tokenUrl='login')

password_hash = PasswordHash.recommended()

DUMMY_HASH = password_hash.hash("dummypassword")

class User(BaseModel):
    name: str
    username: str
    password: str

class UserInDB(BaseModel):
    name: str
    username: str
    hashed_password: str
    role: str = 'default'

class UserResponse(BaseModel):
    name: str
    username: str
    role: str

class Token(BaseModel):
    access_token: str
    token_type: str

def get_password_hash(password: str):
    return password_hash.hash(password)

def verify_password(plain_password: str, hashed_password: str):
    return password_hash.verify(plain_password, hashed_password)


@app.get('/')
async def root():
    return {
        "message": "Hello world!"
    }

users: dict[str, UserInDB] = {}

async def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]) :
    credential_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Cannot verify credentials",
        headers={"WWW-Authenticate": "bearer"}
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str | None = payload.get('sub')
        if username is None:
            raise credential_exception
    except:
        raise credential_exception
    user: UserInDB | None = users.get(username)
    if user is None:
        raise  credential_exception
    return user 

@app.get('/me', response_model=UserResponse)
async def read_me(current_user: Annotated[ UserInDB, Depends(get_current_user)]):
    return current_user


# pass status code in params, can add response model too( what will it return)
# check for username in db, if already there just return the msg
# hash the password, create a new user in the db,  return the user model
@app.post('/register', status_code=status.HTTP_201_CREATED, response_model=UserResponse)
async def register_user(user: User):

    if user.username in users:
        raise HTTPException(
            status_code=400,
            detail='Username already registered!'
        )
    hashed_password = get_password_hash(user.password)
    new_user = UserInDB(
        username=user.username,
        hashed_password=hashed_password,
        name=user.name
    )

    # not needed when you add response model to the param (it already skips the hashed password)
    # response_model = UserResponse(
    #     username=new_user.username,
    #     name=new_user.name,
    #     role=new_user.role
    # )

    users[user.username] = new_user

    return new_user

def create_access_token(data: dict, expires_delta: timedelta | None = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(UTC) + expires_delta
    else:
        expire = datetime.now(UTC) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, ALGORITHM)
    print(encoded_jwt)
    return encoded_jwt


def authenticate_user(username: str, password: str) -> UserInDB | None:
    user: UserInDB | None = users.get(username)
    # When the user is not in the db, check with a dummy password coz: 
    # Argon2 is deliberately slow, so the response time alone shows whether a username exists
    # if not user:
    #     return None
    if not user:
        verify_password(password, DUMMY_HASH)
        return None
    elif not verify_password(password, users[username].hashed_password):
        return None
    return user


# if not in db, raise exception
# verify the password using the inbuilt very func
# return user or raise exception
@app.post('/login', response_model=Token)
async def login_user(form_data: Annotated[OAuth2PasswordRequestForm, Depends()]):

    user: UserInDB | None = authenticate_user(form_data.username, form_data.password)

    if not user:
        raise HTTPException(
            status_code=401,
            detail='Incorrect username or password',
            headers={'WWW-Authenticate': 'Bearer'}
        )

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={
            "sub": user.username
        },
        expires_delta=access_token_expires
    )

    return Token(access_token=access_token, token_type='bearer')

