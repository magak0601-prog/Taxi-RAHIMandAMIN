import json
import os
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from main import Base, app, get_db

TEST_DATABASE = "sqlite:///./pytest_taxi_temp.db"
test_engine = create_engine(TEST_DATABASE, connect_args={"check_same_thread": False})
TestSession = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


def get_test_db():
    session = TestSession()
    try:
        yield session
    finally:
        session.close()


app.dependency_overrides[get_db] = get_test_db


@pytest.fixture(scope="session", autouse=True)
def init_test_database():
    Base.metadata.drop_all(bind=test_engine)
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()
    if os.path.exists("./pytest_taxi_temp.db"):
        os.remove("./pytest_taxi_temp.db")


@pytest.fixture(scope="session")
def api_client():
    return TestClient(app)


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def read_sse_packet(stream) -> tuple[str, dict]:
    event_name = ""
    payload = {}
    for raw_line in stream.iter_lines():
        if not raw_line:
            continue
        if raw_line.startswith("event: "):
            event_name = raw_line.split("event: ", 1)[1]
        elif raw_line.startswith("data: "):
            payload = json.loads(raw_line.split("data: ", 1)[1])
            break
    return event_name, payload


@pytest.fixture(scope="session")
def users_tokens(api_client):
    accounts = [
        {"username": "ivan_pass", "password": "secret_password_1", "role": "passenger"},
        {"username": "alex_driver", "password": "secret_password_2", "role": "driver"},
        {"username": "max_driver", "password": "secret_password_3", "role": "driver"},
    ]
    tokens = {}
    for acc in accounts:
        resp = api_client.post("/api/register", json=acc)
        assert resp.status_code == 200
        tokens[acc["username"]] = resp.json()["token"]
    return tokens


# 1. Регистрация пассажира и водителя
def test_registration_flow(api_client):
    r_p = api_client.post(
        "/api/register",
        json={"username": "check_passenger", "password": "pw1", "role": "passenger"},
    )
    r_d = api_client.post(
        "/api/register",
        json={"username": "check_driver", "password": "pw2", "role": "driver"},
    )
    assert r_p.status_code == 200
    assert r_p.json()["role"] == "passenger"
    assert r_d.status_code == 200
    assert r_d.json()["role"] == "driver"


# 2. Вход с правильным и неправильным паролем
def test_login_valid_and_invalid(api_client, users_tokens):
    fail_resp = api_client.post(
        "/api/login",
        json={"username": "ivan_pass", "password": "incorrect_password"},
    )
    assert fail_resp.status_code == 401

    success_resp = api_client.post(
        "/api/login",
        json={"username": "ivan_pass", "password": "secret_password_1"},
    )
    assert success_resp.status_code == 200
    body = success_resp.json()
    assert "token" in body and len(body["token"]) > 10


# 3. Создание заказа пассажиром
def test_passenger_creates_order(api_client, users_tokens):
    resp = api_client.post(
        "/api/orders",
        json={"origin": "Ленина 10", "destination": "Мира 45", "price": 450},
        headers=auth_header(users_tokens["ivan_pass"]),
    )
    assert resp.status_code == 200
    order_id = resp.json()["id"]

    my_orders = api_client.get(
        "/api/orders/my",
        headers=auth_header(users_tokens["ivan_pass"]),
    ).json()
    assert any(item["id"] == order_id and item["status"] == "open" for item in my_orders)
# 4. Попытка создать заказ от имени водителя
def test_driver_cannot_create_order(api_client, users_tokens):
    resp = api_client.post(
        "/api/orders",
        json={"origin": "Пушкина 1", "destination": "Гоголя 2", "price": 300},
        headers=auth_header(users_tokens["alex_driver"]),
    )
    assert resp.status_code == 403


# 5. Отправка отклика водителем
def test_driver_sends_offer(api_client, users_tokens):
    order = api_client.post(
        "/api/orders",
        json={"origin": "Университет", "destination": "ТЦ Галерея", "price": 500},
        headers=auth_header(users_tokens["ivan_pass"]),
    ).json()

    offer_resp = api_client.post(
        f"/api/orders/{order['id']}/offers",
        json={"price": 480, "eta_minutes": 7},
        headers=auth_header(users_tokens["alex_driver"]),
    )
    assert offer_resp.status_code == 200


# 6. Повторный отклик одного водителя на тот же заказ
def test_driver_duplicate_offer_rejected(api_client, users_tokens):
    order = api_client.post(
        "/api/orders",
        json={"origin": "Стадион", "destination": "Парк Победы", "price": 350},
        headers=auth_header(users_tokens["ivan_pass"]),
    ).json()

    first = api_client.post(
        f"/api/orders/{order['id']}/offers",
        json={"price": 350, "eta_minutes": 4},
        headers=auth_header(users_tokens["alex_driver"]),
    )
    assert first.status_code == 200

    second = api_client.post(
        f"/api/orders/{order['id']}/offers",
        json={"price": 320, "eta_minutes": 3},
        headers=auth_header(users_tokens["alex_driver"]),
    )
    assert second.status_code == 400


# 7. Попытка отправить отклик от имени пассажира
def test_passenger_cannot_send_offer(api_client, users_tokens):
    order = api_client.post(
        "/api/orders",
        json={"origin": "Аэропорт", "destination": "Гостиница", "price": 1200},
        headers=auth_header(users_tokens["ivan_pass"]),
    ).json()

    resp = api_client.post(
        f"/api/orders/{order['id']}/offers",
        json={"price": 1000, "eta_minutes": 10},
        headers=auth_header(users_tokens["ivan_pass"]),
    )
    assert resp.status_code == 403


# 8. Получение нового заказа через SSE
def test_sse_broadcasts_new_order_to_driver(api_client, users_tokens):
    driver_token = users_tokens["alex_driver"]
    with api_client.stream("GET", f"/api/events?token={driver_token}") as sse_stream:
        created = api_client.post(
            "/api/orders",
            json={"origin": "Набережная", "destination": "Музей", "price": 400},
            headers=auth_header(users_tokens["ivan_pass"]),
        ).json()

        ev_type, ev_data = read_sse_packet(sse_stream)
        assert ev_type == "order_created"
        assert ev_data["id"] == created["id"]
        assert ev_data["origin"] == "Набережная"


# 9 и 10. Выбор водителя пассажиром + уведомление остальных водителей через SSE
def test_accept_driver_and_notify_others_via_sse(api_client, users_tokens):
    pass_hdr = auth_header(users_tokens["ivan_pass"])
    order_id = api_client.post(
        "/api/orders",
        json={"origin": "Офис", "destination": "Дом", "price": 600},
        headers=pass_hdr,
    ).json()["id"]

    api_client.post(
        f"/api/orders/{order_id}/offers",
        json={"price": 590, "eta_minutes": 5},
        headers=auth_header(users_tokens["alex_driver"]),
    )
    api_client.post(
        f"/api/orders/{order_id}/offers",
        json={"price": 610, "eta_minutes": 8},
        headers=auth_header(users_tokens["max_driver"]),
    )

    orders_list = api_client.get("/api/orders/my", headers=pass_hdr).json()
    current_order = next(o for o in orders_list if o["id"] == order_id)
    chosen_offer = next(off for off in current_order["offers"] if off["driver_name"] == "alex_driver")

    with api_client.stream("GET", f"/api/events?token={users_tokens['max_driver']}") as other_driver_sse:
        accept_resp = api_client.post(
            f"/api/orders/{order_id}/accept/{chosen_offer['id']}",
            headers=pass_hdr,
        )
        assert accept_resp.status_code == 200

        # Проверяем, что заказ закрепился за выбранным водителем
        updated_orders = api_client.get("/api/orders/my", headers=pass_hdr).json()
        updated = next(o for o in updated_orders if o["id"] == order_id)
        assert updated["status"] == "assigned"
        assert updated["driver_id"] == chosen_offer["driver_id"]

        # Проверяем, что второй водитель получил SSE о закрытии заказа
        ev_type, ev_data = read_sse_packet(other_driver_sse)
        assert ev_type == "order_closed"
        assert ev_data["order_id"] == order_id


# 11. Отмена заказа пассажиром
def test_passenger_cancels_order_and_blocks_offers(api_client, users_tokens):
    pass_hdr = auth_header(users_tokens["ivan_pass"])
    order_id = api_client.post(
        "/api/orders",
        json={"origin": "Рынок", "destination": "Автовокзал", "price": 270},
        headers=pass_hdr,
    ).json()["id"]

    cancel_resp = api_client.post(f"/api/orders/{order_id}/cancel", headers=pass_hdr)
    assert cancel_resp.status_code == 200

    orders_list = api_client.get("/api/orders/my", headers=pass_hdr).json()
    target = next(o for o in orders_list if o["id"] == order_id)
    assert target["status"] == "cancelled"

    late_offer = api_client.post(
        f"/api/orders/{order_id}/offers",
        json={"price": 260, "eta_minutes": 4},
        headers=auth_header(users_tokens["alex_driver"]),
    )
    assert late_offer.status_code == 400
