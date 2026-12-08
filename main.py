from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import secrets
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Iterator, Literal

import jwt
from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from PIL import Image, ImageDraw, ImageOps, UnidentifiedImageError
from pydantic import BaseModel, Field, model_validator

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_IMAGE_PIXELS = 40_000_000
MAX_TRANSFORMED_BYTES = 25 * 1024 * 1024
TRANSFORM_LIMIT = 30
TRANSFORM_WINDOW_SECONDS = 60
TOKEN_LIFETIME = timedelta(hours=12)
IMAGE_FORMATS = {
    "JPEG": ("image/jpeg", ".jpg"),
    "PNG": ("image/png", ".png"),
    "WEBP": ("image/webp", ".webp"),
}
FORMAT_NAMES = {"jpeg": "JPEG", "png": "PNG", "webp": "WEBP"}


@dataclass(frozen=True)
class Settings:
    jwt_secret_key: str | None
    database_path: Path
    storage_path: Path

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            jwt_secret_key=os.getenv("JWT_SECRET_KEY"),
            database_path=Path(os.getenv("DATABASE_PATH", "./data/images.db")),
            storage_path=Path(os.getenv("STORAGE_PATH", "./data/uploads")),
        )

    def validate(self) -> None:
        if not self.jwt_secret_key or len(self.jwt_secret_key) < 32:
            raise RuntimeError("JWT_SECRET_KEY must contain at least 32 characters.")


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)


class UserResponse(BaseModel):
    id: str
    username: str
    token: str
    token_type: str = "bearer"


class Resize(BaseModel):
    width: int = Field(gt=0, le=10_000)
    height: int = Field(gt=0, le=10_000)

    @model_validator(mode="after")
    def limit_pixel_count(self) -> Resize:
        if self.width * self.height > MAX_IMAGE_PIXELS:
            raise ValueError("Resize dimensions exceed the allowed pixel limit.")
        return self


class Crop(BaseModel):
    width: int = Field(gt=0, le=10_000)
    height: int = Field(gt=0, le=10_000)
    x: int = Field(ge=0, le=10_000)
    y: int = Field(ge=0, le=10_000)


class Filters(BaseModel):
    grayscale: bool = False
    sepia: bool = False


class Transformations(BaseModel):
    resize: Resize | None = None
    crop: Crop | None = None
    rotate: float | None = Field(default=None, ge=-3600, le=3600)
    watermark: str | None = Field(default=None, min_length=1, max_length=100)
    flip: bool = False
    mirror: bool = False
    quality: int = Field(default=90, ge=1, le=100)
    format: Literal["jpeg", "png", "webp"] | None = None
    filters: Filters = Field(default_factory=Filters)

    @model_validator(mode="after")
    def require_operation(self) -> Transformations:
        if not any(
            (
                self.resize,
                self.crop,
                self.rotate is not None,
                self.watermark,
                self.flip,
                self.mirror,
                self.format,
                self.filters.grayscale,
                self.filters.sepia,
            )
        ):
            raise ValueError("At least one image transformation must be specified.")
        return self


class TransformRequest(BaseModel):
    transformations: Transformations


class ImageResponse(BaseModel):
    id: str
    filename: str
    width: int
    height: int
    format: str
    size_bytes: int
    url: str
    created_at: str


class ImagePage(BaseModel):
    items: list[ImageResponse]
    page: int
    limit: int
    total: int


@contextmanager
def connect(database_path: Path) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(database_path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database(database_path: Path) -> None:
    database_path.parent.mkdir(parents=True, exist_ok=True)
    with connect(database_path) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS images (
                id TEXT PRIMARY KEY,
                owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                filename TEXT NOT NULL,
                storage_name TEXT NOT NULL UNIQUE,
                width INTEGER NOT NULL,
                height INTEGER NOT NULL,
                format TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS images_owner_created
                ON images(owner_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS transform_requests (
                owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS transform_requests_owner_time
                ON transform_requests(owner_id, created_at);
            """
        )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return "scrypt${}${}".format(
        base64.urlsafe_b64encode(salt).decode(),
        base64.urlsafe_b64encode(digest).decode(),
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, encoded_salt, encoded_digest = stored_hash.split("$")
        if algorithm != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(encoded_salt)
        expected_digest = base64.urlsafe_b64decode(encoded_digest)
        actual_digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
        return hmac.compare_digest(actual_digest, expected_digest)
    except (ValueError, TypeError):
        return False


def create_token(settings: Settings, user_id: str) -> str:
    settings.validate()
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": user_id, "iat": now, "exp": now + TOKEN_LIFETIME},
        settings.jwt_secret_key,
        algorithm="HS256",
    )


def image_response(row: sqlite3.Row) -> ImageResponse:
    return ImageResponse(
        id=row["id"],
        filename=row["filename"],
        width=row["width"],
        height=row["height"],
        format=row["format"],
        size_bytes=row["size_bytes"],
        url=f"/images/{row['id']}",
        created_at=row["created_at"],
    )


def get_owned_image(database_path: Path, image_id: str, owner_id: str) -> sqlite3.Row:
    with connect(database_path) as connection:
        row = connection.execute(
            "SELECT * FROM images WHERE id = ? AND owner_id = ?",
            (image_id, owner_id),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Image not found.")
    return row


def image_details(content: bytes) -> tuple[str, int, int]:
    try:
        with Image.open(io.BytesIO(content)) as image:
            image_format = image.format
            width, height = image.size
            if image_format not in IMAGE_FORMATS:
                raise HTTPException(status_code=415, detail="Only JPEG, PNG, and WebP images are supported.")
            if width * height > MAX_IMAGE_PIXELS:
                raise HTTPException(status_code=413, detail="Image dimensions exceed the allowed limit.")
            image.verify()
        return image_format, width, height
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as error:
        raise HTTPException(status_code=400, detail="The uploaded file is not a valid image.") from error


def save_image(
    settings: Settings,
    owner_id: str,
    filename: str,
    content: bytes,
    image_format: str,
    width: int,
    height: int,
) -> sqlite3.Row:
    image_id = str(uuid.uuid4())
    extension = IMAGE_FORMATS[image_format][1]
    storage_name = f"{image_id}{extension}"
    settings.storage_path.mkdir(parents=True, exist_ok=True)
    destination = settings.storage_path / storage_name
    temporary = settings.storage_path / f"{storage_name}.tmp"
    temporary.write_bytes(content)
    temporary.replace(destination)
    created_at = datetime.now(timezone.utc).isoformat()
    try:
        with connect(settings.database_path) as connection:
            connection.execute(
                """
                INSERT INTO images
                    (id, owner_id, filename, storage_name, width, height, format, size_bytes, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (image_id, owner_id, filename, storage_name, width, height, image_format, len(content), created_at),
            )
            row = connection.execute("SELECT * FROM images WHERE id = ?", (image_id,)).fetchone()
    except sqlite3.Error:
        destination.unlink(missing_ok=True)
        raise
    return row


def enforce_transform_limit(database_path: Path, owner_id: str) -> None:
    now = time.time()
    cutoff = now - TRANSFORM_WINDOW_SECONDS
    with connect(database_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DELETE FROM transform_requests WHERE created_at < ?", (cutoff,))
        count = connection.execute(
            "SELECT COUNT(*) FROM transform_requests WHERE owner_id = ? AND created_at >= ?",
            (owner_id, cutoff),
        ).fetchone()[0]
        if count >= TRANSFORM_LIMIT:
            connection.rollback()
            raise HTTPException(
                status_code=429,
                detail="Transformation rate limit exceeded. Try again in one minute.",
                headers={"Retry-After": str(TRANSFORM_WINDOW_SECONDS)},
            )
        connection.execute(
            "INSERT INTO transform_requests (owner_id, created_at) VALUES (?, ?)",
            (owner_id, now),
        )
        connection.commit()


def apply_transformations(content: bytes, transformations: Transformations) -> tuple[bytes, str, int, int]:
    try:
        with Image.open(io.BytesIO(content)) as source:
            source.seek(0)
            source_format = source.format
            image = ImageOps.exif_transpose(source).copy()
    except (UnidentifiedImageError, OSError) as error:
        raise HTTPException(status_code=500, detail="Stored source image could not be decoded.") from error

    if transformations.resize:
        image = image.resize(
            (transformations.resize.width, transformations.resize.height),
            Image.Resampling.LANCZOS,
        )
    if transformations.crop:
        crop = transformations.crop
        if crop.x + crop.width > image.width or crop.y + crop.height > image.height:
            raise HTTPException(status_code=400, detail="Crop area extends beyond the image bounds.")
        image = image.crop((crop.x, crop.y, crop.x + crop.width, crop.y + crop.height))
    if transformations.rotate is not None:
        image = image.rotate(transformations.rotate, expand=True, resample=Image.Resampling.BICUBIC)
    if transformations.flip:
        image = ImageOps.flip(image)
    if transformations.mirror:
        image = ImageOps.mirror(image)
    if transformations.filters.grayscale:
        image = ImageOps.grayscale(image)
    if transformations.filters.sepia:
        image = ImageOps.colorize(ImageOps.grayscale(image), "#704214", "#fff0d0")
    if transformations.watermark:
        if image.mode not in ("RGB", "RGBA"):
            image = image.convert("RGBA")
        draw = ImageDraw.Draw(image)
        bounds = draw.textbbox((0, 0), transformations.watermark)
        text_width = bounds[2] - bounds[0]
        text_height = bounds[3] - bounds[1]
        position = (max(0, image.width - text_width - 12), max(0, image.height - text_height - 12))
        draw.text(position, transformations.watermark, fill=(255, 255, 255, 220), stroke_width=1, stroke_fill=(0, 0, 0, 180))

    image_format = FORMAT_NAMES.get(transformations.format, source_format)
    if image_format == "JPEG" and image.mode not in ("RGB", "L"):
        rgba = image.convert("RGBA")
        background = Image.new("RGB", rgba.size, "white")
        background.paste(rgba, mask=rgba.getchannel("A"))
        image = background
    elif image_format == "JPEG" and image.mode == "RGBA":
        image = image.convert("RGB")

    width, height = image.size
    if width * height > MAX_IMAGE_PIXELS:
        raise HTTPException(status_code=413, detail="Transformed dimensions exceed the allowed limit.")
    output = io.BytesIO()
    save_options: dict[str, object] = {}
    if image_format in ("JPEG", "WEBP"):
        save_options["quality"] = transformations.quality
    if image_format == "PNG":
        save_options["optimize"] = True
    image.save(output, format=image_format, **save_options)
    result = output.getvalue()
    if len(result) > MAX_TRANSFORMED_BYTES:
        raise HTTPException(status_code=413, detail="Transformed image exceeds the allowed size.")
    return result, image_format, width, height


def create_app(settings: Settings | None = None) -> FastAPI:
    app_settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        app_settings.validate()
        app_settings.storage_path.mkdir(parents=True, exist_ok=True)
        initialize_database(app_settings.database_path)
        yield

    application = FastAPI(
        title="Image Processing Service",
        description="Authenticated image uploads, transformations, and retrieval.",
        version="1.0.0",
        lifespan=lifespan,
    )
    bearer = HTTPBearer(auto_error=False)

    def current_user(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    ) -> sqlite3.Row:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(status_code=401, detail="Bearer token required.", headers={"WWW-Authenticate": "Bearer"})
        try:
            payload = jwt.decode(credentials.credentials, app_settings.jwt_secret_key, algorithms=["HS256"])
            user_id = payload.get("sub")
            if not isinstance(user_id, str):
                raise jwt.InvalidTokenError("Missing subject.")
        except (jwt.PyJWTError, TypeError, RuntimeError) as error:
            raise HTTPException(status_code=401, detail="Invalid or expired token.", headers={"WWW-Authenticate": "Bearer"}) from error
        with connect(app_settings.database_path) as connection:
            user = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None:
            raise HTTPException(status_code=401, detail="Invalid or expired token.", headers={"WWW-Authenticate": "Bearer"})
        return user

    @application.post("/register", response_model=UserResponse, status_code=201)
    def register(credentials: Credentials):
        app_settings.validate()
        user_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        try:
            with connect(app_settings.database_path) as connection:
                connection.execute(
                    "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (user_id, credentials.username, hash_password(credentials.password), created_at),
                )
        except sqlite3.IntegrityError as error:
            raise HTTPException(status_code=409, detail="Username is already registered.") from error
        return UserResponse(
            id=user_id,
            username=credentials.username,
            token=create_token(app_settings, user_id),
        )

    @application.post("/login", response_model=UserResponse)
    def login(credentials: Credentials):
        with connect(app_settings.database_path) as connection:
            user = connection.execute(
                "SELECT * FROM users WHERE username = ? COLLATE NOCASE",
                (credentials.username,),
            ).fetchone()
        if user is None or not verify_password(credentials.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        return UserResponse(
            id=user["id"],
            username=user["username"],
            token=create_token(app_settings, user["id"]),
        )

    @application.post("/images", response_model=ImageResponse, status_code=201)
    async def upload_image(
        file: Annotated[UploadFile, File()],
        user: sqlite3.Row = Depends(current_user),
    ):
        chunks: list[bytes] = []
        size = 0
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Uploaded file exceeds the 10 MB limit.")
            chunks.append(chunk)
        content = b"".join(chunks)
        image_format, width, height = image_details(content)
        image_format = image_format.upper()
        filename = Path(file.filename or "image").name[:255]
        row = save_image(
            app_settings,
            user["id"],
            filename,
            content,
            image_format,
            width,
            height,
        )
        return image_response(row)

    @application.get("/images", response_model=ImagePage)
    def list_images(
        user: sqlite3.Row = Depends(current_user),
        page: Annotated[int, Query(ge=1)] = 1,
        limit: Annotated[int, Query(ge=1, le=100)] = 10,
    ):
        with connect(app_settings.database_path) as connection:
            total = connection.execute(
                "SELECT COUNT(*) FROM images WHERE owner_id = ?",
                (user["id"],),
            ).fetchone()[0]
            rows = connection.execute(
                """
                SELECT * FROM images WHERE owner_id = ?
                ORDER BY created_at DESC LIMIT ? OFFSET ?
                """,
                (user["id"], limit, (page - 1) * limit),
            ).fetchall()
        return ImagePage(
            items=[image_response(row) for row in rows],
            page=page,
            limit=limit,
            total=total,
        )

    @application.post("/images/{image_id}/transform", response_model=ImageResponse, status_code=201)
    def transform_image(
        image_id: str,
        request: TransformRequest,
        user: sqlite3.Row = Depends(current_user),
    ):
        source_row = get_owned_image(app_settings.database_path, image_id, user["id"])
        enforce_transform_limit(app_settings.database_path, user["id"])
        source_path = app_settings.storage_path / source_row["storage_name"]
        if not source_path.is_file():
            raise HTTPException(status_code=500, detail="Stored image file is missing.")
        transformed, image_format, width, height = apply_transformations(
            source_path.read_bytes(),
            request.transformations,
        )
        filename = Path(source_row["filename"]).stem + "-transformed"
        row = save_image(
            app_settings,
            user["id"],
            filename,
            transformed,
            image_format,
            width,
            height,
        )
        return image_response(row)

    @application.get("/images/{image_id}")
    def retrieve_image(image_id: str, user: sqlite3.Row = Depends(current_user)):
        row = get_owned_image(app_settings.database_path, image_id, user["id"])
        path = app_settings.storage_path / row["storage_name"]
        if not path.is_file():
            raise HTTPException(status_code=500, detail="Stored image file is missing.")
        return FileResponse(
            path,
            media_type=IMAGE_FORMATS[row["format"]][0],
            filename=row["filename"],
            headers={
                "X-Image-Id": row["id"],
                "X-Image-Width": str(row["width"]),
                "X-Image-Height": str(row["height"]),
            },
        )

    return application


app = create_app()
