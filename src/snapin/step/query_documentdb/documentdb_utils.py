import logging
import json
import re
from typing import Dict

import boto3
from pymongo import MongoClient


logger = logging.getLogger(__name__)


def get_db_credentials(secret_name: str) -> Dict[str, str]:
    """
    Retrieve database credentials from AWS Secrets Manager.
    
    Expected secret structure:
    {
        "MONGO_URL": "mongodb://user:pass@host:port/...",
        "docdb_pw": "password",
        "api_key": "key"
    }
    """
    logger.info(f"Retrieving credentials from secret: {secret_name}")
    
    client = boto3.client('secretsmanager')
    response = client.get_secret_value(SecretId=secret_name)
    
    secret = json.loads(response['SecretString'])
    logger.info(f"Retrieved secret with keys: {list(secret.keys())}")
    
    return secret


def connect_to_documentdb(
    mongo_url: str = None,
    pem_file_path: str = None,
    host: str = None,
    port: int = 27017,
    username: str = None,
    password: str = None
) -> MongoClient:
    """
    Connect to DocumentDB using connection parameters.
    
    Args:
        mongo_url: Full MongoDB connection string (takes precedence if provided)
        pem_file_path: Path to PEM file for SSL/TLS connection (optional)
        host: DocumentDB host address
        port: DocumentDB port (default: 27017)
        username: Database username
        password: Database password
    """
    if mongo_url:
        connection_string = mongo_url
        logger.info("Connecting to DocumentDB using provided mongo_url")
    
    elif host and username and password:
        # Build connection string with TLS settings
        tls_ca_file = pem_file_path or "/etc/ssl/certs/ca-certificates.crt"
        connection_string = (
            f"mongodb://{username}:{password}@{host}:{port}/"
            f"?tls=true&tlsCAFile={tls_ca_file}&retryWrites=false"
        )
        logger.info(f"Connecting to DocumentDB at {host}:{port}")
    
    else:
        raise ValueError(
            "Must provide either: mongo_url or (host, username, password)"
        )
    
    # build connection options
    client_options = {}

    # if pem_file_path is provided, always use it — replacing any relative
    # tlsCAFile already embedded in the connection string
    if pem_file_path:
        # strip existing tlsCAFile param from the connection string so we
        # can supply it via client_options with the correct absolute path
        connection_string = re.sub(
            r"[&?]?tlsCAFile=[^&]*", "", connection_string
        )
        client_options["tlsCAFile"] = pem_file_path
        logger.info(f"Using PEM file for TLS: {pem_file_path}")
    
    client = MongoClient(connection_string, **client_options)
    
    # test connection
    client.admin.command('ping')
    logger.info("✓ Successfully connected to DocumentDB")
    
    return client

