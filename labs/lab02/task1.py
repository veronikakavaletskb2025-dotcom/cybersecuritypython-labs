import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta


class User:
    def __init__(self, username, password):
        self.username = username
        self.salt = secrets.token_bytes(16)
        self.password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.salt,
            600_000
        )

    def check_password(self, password):
        entered_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.salt,
            600_000
        )
        return hmac.compare_digest(
            self.password_hash,
            entered_hash
        )

class Admin(User):
    def __init__(self, username, password):
        super().__init__(username, password)
        self.role = "admin"

    def show_role(self):
        return self.role

class Session:
    def __init__(self, ip: str):
        self.ip = ip
        self.login_time = datetime.now(UTC)
        self.last_activity = self.login_time

    def touch(self):
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        if timeout_sec <= 0:
            raise ValueError(
                "Час очікування має бути додатним"
            )

        current_time = datetime.now(UTC)

        return current_time - self.last_activity < timedelta(
            seconds=timeout_sec
        )

class AuditLog:
    def __init__(self):
        self.events = []

    def add_event(self, username, action):
        event = {
            "username": username,
            "action": action,
            "time": datetime.now(UTC).isoformat()
        }
        self.events.append(event)

    def show_events(self):
        for event in self.events:
            print(
                f"Користувач: {event['username']}, "
                f"Дія: {event['action']}, "
                f"Час: {event['time']}"
            )

class UserAccount:
    def __init__(self, user, audit_log):
        self.user = user
        self.audit_log = audit_log
        self.session = None

    def login(self, password, ip):
        if self.user.check_password(password):
            self.session = Session(ip)

            self.audit_log.add_event(
                self.user.username,
                "Успішний вхід"
            )
            return True

        self.audit_log.add_event(
            self.user.username,
            "Невдалий вхід"
        )
        return False

    def logout(self):
        if self.session is not None:
            self.audit_log.add_event(
                self.user.username,
                "Вихід із системи"
            )
            self.session = None
            return True

        return False


# Головна функція програми
def main():
    print("Лабораторна робота №2")
    print("Варіант 12")
    print("Завдання №1 — Система керування користувачами")

    user = User("student12", "TestPass123!")

    print("\n--- Користувач ---")
    print("Ім'я:", user.username)
    print(
        "Правильний пароль:",
        user.check_password("TestPass123!")
    )
    print(
        "Неправильний пароль:",
        user.check_password("wrong")
    )

    admin = Admin("admin12", "AdminPass123!")

    print("\n--- Адміністратор ---")
    print("Ім'я:", admin.username)
    print("Роль:", admin.show_role())
    print(
        "Перевірка пароля:",
        admin.check_password("AdminPass123!")
    )

    session = Session("192.168.1.10")

    print("\n--- Сеанс ---")
    print("IP-адреса:", session.ip)
    print("Час входу:", session.login_time)
    print("Сеанс активний:", session.is_active(900))

    session.touch()
    print("Остання активність:", session.last_activity)

    audit = AuditLog()

    audit.add_event("student12", "Вхід у систему")
    audit.add_event("admin12", "Вхід адміністратора")

    print("\n--- Журнал подій ---")
    audit.show_events()

    account = UserAccount(user, audit)

    print("\n--- Перевірка UserAccount ---")

    print(
        "Вхід із неправильним паролем:",
        account.login("wrong", "192.168.1.10")
    )

    print(
        "Вхід із правильним паролем:",
        account.login("TestPass123!", "192.168.1.10")
    )

    print(
        "Сеанс створено:",
        account.session is not None
    )

    print(
        "Вихід із системи:",
        account.logout()
    )

    print(
        "Сеанс завершено:",
        account.session is None
    )

    print("\n--- Оновлений журнал подій ---")
    audit.show_events()

    print("\nПрограму завершено успішно!")


if __name__ == "__main__":
    main()
