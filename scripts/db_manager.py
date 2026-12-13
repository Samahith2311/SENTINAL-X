# SENTINEL-X Database Manager CLI
# Allows Defense Center Admin to view, inspect, and delete collections and documents in MongoDB
import os
import sys
import json
from bson import ObjectId
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))
from app.database import get_db, init_db

def json_serial(obj):
    if isinstance(obj, (datetime,)):
        return obj.isoformat()
    if isinstance(obj, ObjectId):
        return str(obj)
    return str(obj)

def list_collections():
    db = get_db()
    print("\n" + "=" * 60)
    print("SENTINEL-X MONGODB COLLECTIONS OVERVIEW")
    print("=" * 60)
    collections = sorted(db.list_collection_names())
    print(f"{'Collection Name':<28} | {'Document Count':<15}")
    print("-" * 60)
    total_docs = 0
    for name in collections:
        count = db[name].count_documents({})
        total_docs += count
        print(f"{name:<28} | {count:<15}")
    print("-" * 60)
    print(f"Total Collections: {len(collections)} | Total Documents: {total_docs}\n")

def view_documents(collection_name: str, limit: int = 10):
    db = get_db()
    if collection_name not in db.list_collection_names():
        print(f"[!] Collection '{collection_name}' does not exist.")
        return
    col = db[collection_name]
    count = col.count_documents({})
    docs = list(col.find().sort("_id", -1).limit(limit))
    print(f"\n[*] Showing {len(docs)} of {count} documents from '{collection_name}':")
    print("-" * 70)
    for i, doc in enumerate(docs, 1):
        print(f"--- Document #{i} (ID: {doc.get('_id')}) ---")
        print(json.dumps(doc, indent=2, default=json_serial))
    print("-" * 70 + "\n")

def delete_document(collection_name: str, doc_id: str):
    db = get_db()
    if collection_name not in db.list_collection_names():
        print(f"[!] Collection '{collection_name}' does not exist.")
        return
    col = db[collection_name]
    
    # Try ObjectId first, then string
    query = None
    try:
        query = {"_id": ObjectId(doc_id)}
        res = col.delete_one(query)
    except Exception:
        res = None

    if not res or res.deleted_count == 0:
        res = col.delete_one({"_id": doc_id})

    if res.deleted_count > 0:
        print(f"[+] Successfully deleted document with ID '{doc_id}' from '{collection_name}'.")
    else:
        print(f"[!] No document matching ID '{doc_id}' found in '{collection_name}'.")

def clear_collection(collection_name: str):
    db = get_db()
    if collection_name not in db.list_collection_names():
        print(f"[!] Collection '{collection_name}' does not exist.")
        return
    
    confirm = input(f"Are you sure you want to delete ALL documents in '{collection_name}'? Type 'YES': ").strip()
    if confirm != "YES":
        print("[*] Aborted. No documents were deleted.")
        return
    
    count = db[collection_name].count_documents({})
    db[collection_name].delete_many({})
    print(f"[+] Successfully cleared '{collection_name}'. Deleted {count} documents.")

def interactive_menu():
    init_db()
    while True:
        print("=" * 60)
        print("       SENTINEL-X MONGODB ADMIN EXPLORER")
        print("=" * 60)
        print("1. List all collections and document counts")
        print("2. View recent documents in a collection")
        print("3. Delete a specific document by ID")
        print("4. Clear all documents in a collection")
        print("5. Exit")
        choice = input("\nSelect option (1-5): ").strip()

        if choice == "1":
            list_collections()
        elif choice == "2":
            col = input("Enter collection name (e.g. events, alerts, incidents): ").strip()
            limit = input("Enter limit (default 10): ").strip()
            view_documents(col, int(limit) if limit.isdigit() else 10)
        elif choice == "3":
            col = input("Enter collection name: ").strip()
            doc_id = input("Enter document _id: ").strip()
            delete_document(col, doc_id)
        elif choice == "4":
            col = input("Enter collection name to clear: ").strip()
            clear_collection(col)
        elif choice == "5":
            print("Exiting.")
            break
        else:
            print("[!] Invalid option. Please select 1-5.")

if __name__ == "__main__":
    init_db()
    if len(sys.argv) == 1:
        interactive_menu()
    else:
        cmd = sys.argv[1].lower()
        if cmd == "list":
            list_collections()
        elif cmd == "view" and len(sys.argv) >= 3:
            col = sys.argv[2]
            lim = int(sys.argv[3]) if len(sys.argv) >= 4 and sys.argv[3].isdigit() else 10
            view_documents(col, lim)
        elif cmd == "delete" and len(sys.argv) >= 4:
            delete_document(sys.argv[2], sys.argv[3])
        elif cmd == "clear" and len(sys.argv) >= 3:
            clear_collection(sys.argv[2])
        else:
            print("Usage:")
            print("  python scripts/db_manager.py                  # Interactive menu")
            print("  python scripts/db_manager.py list             # List collections and counts")
            print("  python scripts/db_manager.py view <col> [N]   # View N documents in collection")
            print("  python scripts/db_manager.py delete <col> <id># Delete document by ID")
            print("  python scripts/db_manager.py clear <col>      # Clear collection")
