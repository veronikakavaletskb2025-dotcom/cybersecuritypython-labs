
from labs.lab02.task1 import main as task1_main
from labs.lab02.task2 import main as task2_main


def main():
    print("Лабораторна робота №2 — Варіант 12")
    print("Виконала: Кавалець Вероніка")
    print("Група: КБ-105")
    print("-" * 40)

    print("1 — Система керування користувачами")
    print("2 — Аналіз фішингових листів")

    choice = input("Оберіть завдання (1 або 2): ")

    if choice == "1":
        task1_main()
    elif choice == "2":
        task2_main()
    else:
        print("Неправильний номер завдання")


if __name__ == "__main__":
    main()

