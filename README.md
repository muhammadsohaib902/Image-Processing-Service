# Image Processing Service

A FastAPI backend for authenticated image uploads, transformations, and retrieval. It uses SQLite for account and image metadata and local files for image storage. The storage layer can be replaced with object storage when deploying multiple service instances.

## Features

- Username/password registration and login with 12-hour HS256 JWTs
- Scrypt password hashing and per-user access control
- JPEG, PNG, and WebP uploads (10 MB maximum; 40 million pixels maximum)
- Resizing, cropping, rotation, text watermarking, flipping, mirroring, grayscale, sepia, output format, and quality controls
- Transformed images saved as new image records
- Paginated image listing and authenticated binary image retrieval
- Per-user limit of 30 transformations per minute

## Run locally

Requires Python 3.10 or later.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt
$env:JWT_SECRET_KEY = [Convert]::ToBase64String((1..48 | ForEach-Object { Get-Random -Maximum 256 }))
uvicorn main:app --reload
```

Set `DATABASE_PATH` and `STORAGE_PATH` to change the default `./data/images.db` and `./data/uploads` locations. `JWT_SECRET_KEY` must be at least 32 characters long. API documentation is available at `/docs`.

## API

All image routes require `Authorization: Bearer <token>`.

- `POST /register` and `POST /login`: JSON body `{"username":"user1","password":"password123"}`
- `POST /images`: multipart form field `file`
- `GET /images?page=1&limit=10`: paginated metadata list
- `GET /images/{id}`: image bytes with image metadata headers
- `POST /images/{id}/transform`: returns metadata and URL for the newly saved result

Transformation request example:

```json
{
  "transformations": {
    "resize": {"width": 640, "height": 480},
    "crop": {"width": 320, "height": 240, "x": 0, "y": 0},
    "rotate": 90,
    "watermark": "Example",
    "mirror": true,
    "filters": {"grayscale": true},
    "format": "webp",
    "quality": 80
  }
}
```

Resize dimensions are exact, and crop coordinates are measured from the top-left. Only JPEG, PNG, and WebP are accepted as input or output formats.

Project URL: https://roadmap.sh/projects/image-processing-service

## Tests

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest
```
