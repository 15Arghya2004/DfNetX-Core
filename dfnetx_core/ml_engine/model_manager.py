"""
dfnetx_core/ml_engine/model_manager.py
Active Model Manager holding active model reference in a thread-safe, lock-free manner.
Supports updates, registries, rollbacks, and shadow deployment models.
"""
import logging
import threading
from dfnetx_core.ml_engine.model_registry import ModelRegistry
from dfnetx_core.ml_engine.model_loader import ModelLoader

logger = logging.getLogger("dfnetx.ml.manager")

class ModelManager:
    _instance = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            with cls._lock:
                if not cls._instance:
                    cls._instance = super(ModelManager, cls).__new__(cls, *args, **kwargs)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self.registry = ModelRegistry()
        self.active_state = None
        self.active_version = None
        self._active_lock = threading.Lock()
        
        self.shadow_state = None
        self.shadow_version = None
        self._shadow_lock = threading.Lock()
        
        self._initialized = True
        self.load_active_model()
        self.load_shadow_model_from_registry()

    def load_active_model(self) -> bool:
        """Loads the current active model version from the registry."""
        try:
            active_info = self.registry.get_active()
            if active_info:
                ver = active_info["version"]
                state = ModelLoader.load_model_state(ver)
                with self._active_lock:
                    self.active_state = state
                    self.active_version = ver
                logger.info(f"[ModelManager] Loaded active model version: {ver}")
                return True
            else:
                logger.warning("[ModelManager] No active model registered yet.")
                return False
        except Exception as e:
            logger.error(f"[ModelManager] Failed to load active model: {e}")
            return False

    def load_shadow_model_from_registry(self) -> bool:
        """Looks for any model in 'shadow' deployment_state in the registry and loads it."""
        try:
            for m in self.registry.get_all():
                if m.get("deployment_state") == "shadow":
                    ver = m["version"]
                    state = ModelLoader.load_model_state(ver)
                    with self._shadow_lock:
                        self.shadow_state = state
                        self.shadow_version = ver
                    logger.info(f"[ModelManager] Loaded shadow model version: {ver}")
                    return True
            return False
        except Exception as e:
            logger.error(f"[ModelManager] Failed to load shadow model: {e}")
            return False

    def update_active_model(self, version: str, new_state) -> bool:
        """Atomically swaps the active model in memory and updates status in registry."""
        try:
            with self._active_lock:
                self.active_state = new_state
                self.active_version = version
            self.registry.set_active(version)
            logger.info(f"[ModelManager] Atomically updated active model to version: {version}")
            return True
        except Exception as e:
            logger.error(f"[ModelManager] Failed to update active model to version {version}: {e}")
            return False

    def update_shadow_model(self, version: str, new_state) -> bool:
        """Atomically swaps the shadow model in memory and updates status in registry."""
        try:
            with self._shadow_lock:
                self.shadow_state = new_state
                self.shadow_version = version
            self.registry.set_deployment_state(version, "shadow")
            logger.info(f"[ModelManager] Atomically updated shadow model to version: {version}")
            return True
        except Exception as e:
            logger.error(f"[ModelManager] Failed to update shadow model to version {version}: {e}")
            return False

    def rollback_to_version(self, version: str) -> bool:
        """Rolls back the active model to a previously registered version."""
        try:
            target_info = self.registry.get_version(version)
            if not target_info:
                raise ValueError(f"Model version {version} not found in registry.")
            
            state = ModelLoader.load_model_state(version)
            with self._active_lock:
                self.active_state = state
                self.active_version = version
            self.registry.set_active(version, promoted_by="rollback")
            logger.info(f"[ModelManager] Successfully rolled back to model version: {version}")
            return True
        except Exception as e:
            logger.error(f"[ModelManager] Failed to rollback to version {version}: {e}")
            return False

    def get_active_model(self):
        """Returns the active model state. Read-only access is thread-safe and lock-free."""
        return self.active_state

    def get_active_version(self) -> str:
        return self.active_version

    def get_shadow_model(self):
        """Returns the shadow model state. Read-only access is thread-safe and lock-free."""
        return self.shadow_state

    def get_shadow_version(self) -> str:
        return self.shadow_version

