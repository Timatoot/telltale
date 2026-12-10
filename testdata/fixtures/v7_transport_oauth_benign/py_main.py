import os
import uvicorn
from py_app import app

uvicorn.run(app, host=os.getenv("HOST", "127.0.0.1"))
