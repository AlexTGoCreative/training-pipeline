import os
import json
import logging

logger = logging.getLogger(__name__)

#: SageMaker writes per-instance cluster info here for BOTH Training and
#: Processing jobs. Training jobs additionally get it mirrored into
#: SM_CURRENT_HOST/SM_HOSTS env vars by the training toolkit entrypoint --
#: plain ScriptProcessor-based Processing jobs (used by this step) do NOT
#: run that toolkit, so the env vars are never set and this file is the
#: only reliable source.
_RESOURCE_CONFIG_PATH = "/opt/ml/config/resourceconfig.json"


def get_instance_index() -> int:
    """Get the current instance index in multi-instance processing.

    Tries, in order:
    1. SM_CURRENT_HOST / SM_HOSTS env vars (set for Training jobs).
    2. /opt/ml/config/resourceconfig.json (set for Processing jobs).

    Returns:
        Instance index (0, 1, 2, ...).  Defaults to 0 when neither source
        is available or parseable.
    """
    current_host = os.environ.get("SM_CURRENT_HOST")
    hosts = os.environ.get("SM_HOSTS")

    if current_host and hosts:
        try:
            hosts_list = json.loads(hosts)
            instance_index = hosts_list.index(current_host)
            logger.info(f"Instance: {current_host} (index={instance_index} of {len(hosts_list)}) [env vars]")
            return instance_index
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning(f"Failed to parse instance info from env vars: {e}")

    if os.path.exists(_RESOURCE_CONFIG_PATH):
        try:
            with open(_RESOURCE_CONFIG_PATH) as f:
                resource_config = json.load(f)
            current_host = resource_config["current_host"]
            hosts_list = resource_config["hosts"]
            instance_index = hosts_list.index(current_host)
            logger.info(f"Instance: {current_host} (index={instance_index} of {len(hosts_list)}) [resourceconfig.json]")
            return instance_index
        except (json.JSONDecodeError, KeyError, ValueError, OSError) as e:
            logger.warning(f"Failed to parse {_RESOURCE_CONFIG_PATH}: {e}")

    logger.info("No multi-instance info found (env vars or resourceconfig.json), assuming index=0")
    return 0
