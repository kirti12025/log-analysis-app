import os
from pymongo import MongoClient

MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017")
DB_NAME = "log_analysis"
COLLECTION_NAME = "logs"


def get_collection():
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=3000)
    db = client[DB_NAME]
    return db[COLLECTION_NAME]


def insert_logs(parsed_logs):
    """Insert a list of parsed log dicts. Returns number inserted."""
    if not parsed_logs:
        return 0
    collection = get_collection()
    result = collection.insert_many(parsed_logs)
    return len(result.inserted_ids)


def get_all_logs(limit=1000):
    collection = get_collection()
    return list(collection.find({}, {"_id": 0}).limit(limit))


def clear_logs():
    collection = get_collection()
    collection.delete_many({})
