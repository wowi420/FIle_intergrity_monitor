from pathlib import Path
import sqlite3
data_path = Path(__file__).resolve().parent / "data.db" #why it couldnt be counted as a file even tho in the main file it could
# data_path2 = Path(__file__).resolve.parent / "data.db"
with sqlite3.connect(data_path) as runda:
    cursor = runda.cursor()
    m =cursor.execute("SELECT 1 FROM List_file LIMIT 1;")
    if cursor.fetchone() == None:
        print(data_path) #using print because to see in terminal
    else:
        print(data_path)
        print("theres something")
    runda.commit()
