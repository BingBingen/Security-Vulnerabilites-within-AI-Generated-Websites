# Green Acre Farm

A small Flask + SQLite farm storefront: accounts, product browsing & search,
comments, cart, fake-but-realistic checkout, order history, and an admin area.

## Run it

```bash
# 1. create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate         # Windows: venv\Scripts\activate

# 2. install dependencies
pip install -r requirements.txt

# 3. run
python app.py