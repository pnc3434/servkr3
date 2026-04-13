from fastapi import FastAPI, HTTPException, status, Depends, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Optional, List
import secrets
import sqlite3
from contextlib import contextmanager
import jwt
from datetime import datetime, timedelta
from passlib.context import CryptContext
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import os
from dotenv import load_dotenv

load_dotenv()

class Settings:
    MODE = os.getenv("MODE", "DEV")
    DOCS_USER = os.getenv("DOCS_USER", "admin")
    DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "admin123")
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "super-secret-key")
    JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_EXPIRATION_MINUTES = int(os.getenv("JWT_EXPIRATION_MINUTES", "30"))

settings = Settings()

DATABASE_NAME = "users.db"

def init_db():
    with sqlite3.connect(DATABASE_NAME) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS todos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT,
                completed BOOLEAN DEFAULT 0
            )
        """)
        conn.commit()

@contextmanager
def get_db_connection():
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

init_db()

security_basic = HTTPBasic()
security_bearer = HTTPBearer()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def auth_user(credentials: HTTPBasicCredentials = Depends(security_basic)):
    with get_db_connection() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", 
            (credentials.username,)
        ).fetchone()
    
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    
    if not verify_password(credentials.password, user["password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    
    return user

def create_jwt_token(username: str) -> str:
    expiration = datetime.utcnow() + timedelta(minutes=settings.JWT_EXPIRATION_MINUTES)
    payload = {
        "sub": username,
        "exp": expiration,
        "iat": datetime.utcnow()
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

def verify_jwt_token(token: str) -> dict:
    try:
        payload = jwt.decode(
            token, 
            settings.JWT_SECRET_KEY, 
            algorithms=[settings.JWT_ALGORITHM]
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired"
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security_bearer)):
    token = credentials.credentials
    payload = verify_jwt_token(token)
    username = payload.get("sub")
    
    with get_db_connection() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", 
            (username,)
        ).fetchone()
    
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    return user

limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="Server Control Work API")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

class UserBase(BaseModel):
    username: str

class User(UserBase):
    password: str

class UserInDB(UserBase):
    hashed_password: str

class TodoCreate(BaseModel):
    title: str
    description: str

class TodoUpdate(BaseModel):
    title: str
    description: str
    completed: bool

class TodoResponse(BaseModel):
    id: int
    title: str
    description: str
    completed: bool

class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterRequest(BaseModel):
    username: str
    password: str

@app.get("/")
@limiter.limit("10/minute")
def root(request: Request):
    return {"message": "Welcome to Server Control Work API"}

@app.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("1/minute")
def register(request: Request, user_data: RegisterRequest):
    with get_db_connection() as conn:
        existing = conn.execute(
            "SELECT * FROM users WHERE username = ?", 
            (user_data.username,)
        ).fetchone()
        
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="User already exists"
            )
        
        hashed_pw = get_password_hash(user_data.password)
        
        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (user_data.username, hashed_pw)
        )
    
    return {"message": "New user created"}

@app.post("/login")
@limiter.limit("5/minute")
def login(request: Request, login_data: LoginRequest):
    with get_db_connection() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", 
            (login_data.username,)
        ).fetchone()
        
        if not user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found"
            )
        
        if not verify_password(login_data.password, user["password"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authorization failed"
            )
        
        token = create_jwt_token(login_data.username)
        
        return {"access_token": token, "token_type": "bearer"}

@app.get("/protected_resource")
def protected_resource(current_user=Depends(get_current_user)):
    return {"message": "Access granted"}

@app.get("/login-basic")
def login_basic(user=Depends(auth_user)):
    return {"message": f"Welcome, {user['username']}!"}

@app.get("/secret-message")
def secret_message(credentials: HTTPBasicCredentials = Depends(security_basic)):
    correct_username = "admin"
    correct_password = "secret123"
    
    if not secrets.compare_digest(credentials.username, correct_username):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"}
        )
    
    if not secrets.compare_digest(credentials.password, correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"}
        )
    
    return {"message": "You got my secret, welcome"}

@app.post("/todos", response_model=TodoResponse, status_code=status.HTTP_201_CREATED)
def create_todo(todo: TodoCreate):
    with get_db_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO todos (title, description, completed) VALUES (?, ?, ?)",
            (todo.title, todo.description, 0)
        )
        todo_id = cursor.lastrowid
        
        new_todo = conn.execute(
            "SELECT * FROM todos WHERE id = ?", 
            (todo_id,)
        ).fetchone()
    
    return TodoResponse(
        id=new_todo["id"],
        title=new_todo["title"],
        description=new_todo["description"],
        completed=bool(new_todo["completed"])
    )

@app.get("/todos/{todo_id}", response_model=TodoResponse)
def get_todo(todo_id: int):
    with get_db_connection() as conn:
        todo = conn.execute(
            "SELECT * FROM todos WHERE id = ?", 
            (todo_id,)
        ).fetchone()
        
        if not todo:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Todo not found"
            )
    
    return TodoResponse(
        id=todo["id"],
        title=todo["title"],
        description=todo["description"],
        completed=bool(todo["completed"])
    )

@app.put("/todos/{todo_id}", response_model=TodoResponse)
def update_todo(todo_id: int, todo: TodoUpdate):
    with get_db_connection() as conn:
        existing = conn.execute(
            "SELECT * FROM todos WHERE id = ?", 
            (todo_id,)
        ).fetchone()
        
        if not existing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Todo not found"
            )
        
        conn.execute(
            "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
            (todo.title, todo.description, int(todo.completed), todo_id)
        )
        
        updated = conn.execute(
            "SELECT * FROM todos WHERE id = ?", 
            (todo_id,)
        ).fetchone()
    
    return TodoResponse(
        id=updated["id"],
        title=updated["title"],
        description=updated["description"],
        completed=bool(updated["completed"])
    )

@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int):
    with get_db_connection() as conn:
        existing = conn.execute(
            "SELECT * FROM todos WHERE id = ?", 
            (todo_id,)
        ).fetchone()
        
        if not existing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Todo not found"
            )
        
        conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
    
    return {"message": "Todo deleted successfully"}

class RoleChecker:
    def __init__(self, allowed_roles: List[str]):
        self.allowed_roles = allowed_roles
    
    def __call__(self, current_user=Depends(get_current_user)):
        user_role = current_user.get("role", "user")
        if user_role not in self.allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions"
            )
        return current_user

admin_only = RoleChecker(["admin"])
user_or_admin = RoleChecker(["admin", "user"])

@app.get("/admin/resource")
def admin_resource(_=Depends(admin_only)):
    return {"message": "Admin only resource"}

@app.get("/user/resource")
def user_resource(_=Depends(user_or_admin)):
    return {"message": "User or admin resource"}

@app.get("/public/resource")
def public_resource():
    return {"message": "Public resource - read only"}

if settings.MODE == "DEV":
    from fastapi.openapi.docs import get_swagger_ui_html
    
    docs_basic = HTTPBasic()
    
    def verify_docs_auth(credentials: HTTPBasicCredentials = Depends(docs_basic)):
        if not secrets.compare_digest(credentials.username, settings.DOCS_USER):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        if not secrets.compare_digest(credentials.password, settings.DOCS_PASSWORD):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        return credentials
    
    @app.get("/docs", include_in_schema=False)
    async def custom_swagger_ui_html(auth=Depends(verify_docs_auth)):
        return get_swagger_ui_html(
            openapi_url="/openapi.json",
            title=app.title + " - Swagger UI",
            oauth2_redirect_url=app.swagger_ui_oauth2_redirect_url,
            swagger_js_url="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js",
            swagger_css_url="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css",
        )
    
    @app.get("/openapi.json", include_in_schema=False)
    async def get_openapi(auth=Depends(verify_docs_auth)):
        return app.openapi()
    
    @app.get("/redoc", include_in_schema=False)
    async def redoc_html():
        raise HTTPException(status_code=404, detail="Not Found")
else:
    @app.get("/docs", include_in_schema=False)
    async def docs_disabled():
        raise HTTPException(status_code=404, detail="Not Found")
    
    @app.get("/openapi.json", include_in_schema=False)
    async def openapi_disabled():
        raise HTTPException(status_code=404, detail="Not Found")
    
    @app.get("/redoc", include_in_schema=False)
    async def redoc_disabled():
        raise HTTPException(status_code=404, detail="Not Found")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)