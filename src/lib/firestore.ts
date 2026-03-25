import * as admin from 'firebase-admin';

let db: admin.firestore.Firestore | null = null;

export function getDb(): admin.firestore.Firestore {
  if (!db) {
    db = admin.firestore();
    db.settings({
      databaseId: process.env.FIRESTORE_DATABASE_ID || '(default)'
    });
  }
  return db;
}
