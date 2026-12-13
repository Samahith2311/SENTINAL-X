import os

# Ensure all test runs strictly isolate to the sentinel_x_test database
os.environ["MONGODB_DATABASE"] = "sentinel_x_test"
