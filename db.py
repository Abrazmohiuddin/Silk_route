
#import os
#from pathlib import Path

#import psycopg2
#from dotenv import load_dotenv
#from flask import g
#from psycopg2.extras import RealDictCursor


## Load environment variables from the .env file in the project directory
#BASE_DIR = Path(__file__).resolve().parent
#load_dotenv(BASE_DIR / ".env")


#def get_db():
    #"""Return a PostgreSQL connection for the current request."""

   # if "db" not in g:
        #g.db = psycopg2.connect(
           # host=os.getenv("DB_HOST", "localhost"),
            #port=os.getenv("DB_PORT", "5432"),
           # dbname=os.getenv("DB_NAME", "campus_marketplace"),
            #user=os.getenv("DB_USER", "postgres"),
           # password=os.getenv("DB_PASSWORD"),
           # cursor_factory=RealDictCursor,
      #  )

      #  # Enable automatic commits
      #  g.db.autocommit = True

   # return g.db


#def close_db(exception=None):
    #"""Close the database connection when the request finishes."""

    #conn = g.pop("db", None)

   # if conn is not None:
 #       conn.close()
#


import os
from pathlib import Path

import psycopg2
from dotenv import load_dotenv
from flask import g
from psycopg2.extras import RealDictCursor


# Load environment variables from the project's .env file
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def get_db():
    """Return a PostgreSQL connection for the current request."""

    if "db" not in g:
        database_url = os.getenv("DATABASE_URL")

        if database_url:
            # Support both postgres:// and postgresql:// URLs
            if database_url.startswith("postgres://"):
                database_url = database_url.replace(
                    "postgres://", "postgresql://", 1
                )

            g.db = psycopg2.connect(
                database_url,
                cursor_factory=RealDictCursor
            )

        else:
            # Local development database
            g.db = psycopg2.connect(
                host=os.getenv("DB_HOST", "localhost"),
                port=os.getenv("DB_PORT", "5432"),
                dbname=os.getenv("DB_NAME", "campus_marketplace"),
                user=os.getenv("DB_USER", "postgres"),
                password=os.getenv("DB_PASSWORD"),
                cursor_factory=RealDictCursor
            )

        # Enable automatic commits
        g.db.autocommit = True

    return g.db


def close_db(exception=None):
    """Close the database connection when the request finishes."""

    conn = g.pop("db", None)

    if conn is not None:
        conn.close()
