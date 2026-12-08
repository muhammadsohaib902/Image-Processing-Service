import io

from fastapi.testclient import TestClient
from PIL import Image

from main import Settings, create_app


def make_client(tmp_path):
    settings = Settings(
        jwt_secret_key="test-secret-key-with-at-least-32-characters",
        database_path=tmp_path / "images.db",
        storage_path=tmp_path / "uploads",
    )
    return TestClient(create_app(settings))


def make_png(width=8, height=6):
    buffer = io.BytesIO()
    Image.new("RGB", (width, height), color=(200, 30, 40)).save(buffer, format="PNG")
    return buffer.getvalue()


def register(client, username):
    response = client.post(
        "/register",
        json={"username": username, "password": "valid-password-123"},
    )
    assert response.status_code == 201
    return response.json()


def test_register_login_and_duplicate_username(tmp_path):
    with make_client(tmp_path) as client:
        user = register(client, "alice")
        assert user["token_type"] == "bearer"
        assert client.post(
            "/register",
            json={"username": "ALICE", "password": "valid-password-123"},
        ).status_code == 409
        login = client.post(
            "/login",
            json={"username": "alice", "password": "valid-password-123"},
        )
        assert login.status_code == 200
        assert login.json()["id"] == user["id"]
        assert client.post(
            "/login",
            json={"username": "alice", "password": "incorrect-password"},
        ).status_code == 401


def test_upload_transform_retrieve_and_paginate(tmp_path):
    with make_client(tmp_path) as client:
        token = register(client, "alice")["token"]
        headers = {"Authorization": f"Bearer {token}"}
        upload = client.post(
            "/images",
            headers=headers,
            files={"file": ("sample.png", make_png(), "image/png")},
        )
        assert upload.status_code == 201
        original = upload.json()
        assert (original["width"], original["height"], original["format"]) == (8, 6, "PNG")

        transformed = client.post(
            f"/images/{original['id']}/transform",
            headers=headers,
            json={
                "transformations": {
                    "resize": {"width": 4, "height": 3},
                    "filters": {"grayscale": True},
                    "format": "jpeg",
                    "quality": 75,
                }
            },
        )
        assert transformed.status_code == 201
        result = transformed.json()
        assert (result["width"], result["height"], result["format"]) == (4, 3, "JPEG")

        retrieved = client.get(result["url"], headers=headers)
        assert retrieved.status_code == 200
        assert retrieved.headers["content-type"] == "image/jpeg"
        assert Image.open(io.BytesIO(retrieved.content)).size == (4, 3)

        listing = client.get("/images?page=1&limit=1", headers=headers)
        assert listing.status_code == 200
        assert listing.json()["total"] == 2
        assert listing.json()["limit"] == 1
        assert len(listing.json()["items"]) == 1


def test_authentication_and_image_ownership(tmp_path):
    with make_client(tmp_path) as client:
        owner = register(client, "owner")["token"]
        other = register(client, "other")["token"]
        upload = client.post(
            "/images",
            headers={"Authorization": f"Bearer {owner}"},
            files={"file": ("sample.png", make_png(), "image/png")},
        )
        image_id = upload.json()["id"]

        assert client.get("/images").status_code == 401
        assert client.get(
            f"/images/{image_id}",
            headers={"Authorization": f"Bearer {other}"},
        ).status_code == 404


def test_invalid_image_and_out_of_bounds_crop(tmp_path):
    with make_client(tmp_path) as client:
        token = register(client, "alice")["token"]
        headers = {"Authorization": f"Bearer {token}"}
        invalid = client.post(
            "/images",
            headers=headers,
            files={"file": ("bad.png", b"not an image", "image/png")},
        )
        assert invalid.status_code == 400

        upload = client.post(
            "/images",
            headers=headers,
            files={"file": ("sample.png", make_png(), "image/png")},
        )
        cropped = client.post(
            f"/images/{upload.json()['id']}/transform",
            headers=headers,
            json={"transformations": {"crop": {"width": 4, "height": 3, "x": 7, "y": 0}}},
        )
        assert cropped.status_code == 400

        empty = client.post(
            f"/images/{upload.json()['id']}/transform",
            headers=headers,
            json={"transformations": {}},
        )
        assert empty.status_code == 422

        valid_crop = client.post(
            f"/images/{upload.json()['id']}/transform",
            headers=headers,
            json={"transformations": {"crop": {"width": 4, "height": 3, "x": 1, "y": 1}}},
        )
        assert valid_crop.status_code == 201
        assert (valid_crop.json()["width"], valid_crop.json()["height"]) == (4, 3)
        assert valid_crop.json()["format"] == "PNG"
