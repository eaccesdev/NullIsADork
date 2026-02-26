"""
Secret Sanitization Utilities for MadyDorker v7.1.

Provides utilities to mask credentials, API keys, and sensitive data in logs and error messages.
Prevents accidental exposure of secrets through string representations and logging.

CRITICAL FIX #3: Integrated secret masking to prevent credential leakage in logs.
"""

import re
from typing import Any, Dict, Set
from functools import wraps
import logging

logger = logging.getLogger(__name__)


# ============================================================================
# Secret Masking Patterns
# ============================================================================

class SecretMasker:
    """Utility for masking secrets in strings."""
    
    # Patterns for common secrets (used for logging sanitization)
    SECRET_PATTERNS = {
        'api_key': re.compile(r'(api[_-]?key|apikey)[\s=:]*([a-zA-Z0-9_\-]{20,})', re.IGNORECASE),
        'token': re.compile(r'(token|auth[_-]?token|access[_-]?token)[\s=:]*([a-zA-Z0-9_\-]{20,})', re.IGNORECASE),
        'password': re.compile(r'(password|pwd|passwd)[\s=:]*([^\s,}"\']]{8,})', re.IGNORECASE),
        'secret': re.compile(r'(secret|client[_-]?secret)[\s=:]*([a-zA-Z0-9_\-]{20,})', re.IGNORECASE),
        'bearer': re.compile(r'(bearer|authorization)[\s=:]*([a-zA-Z0-9_\-\.]{20,})', re.IGNORECASE),
        'stripe': re.compile(r'(sk_live|pk_live)_[a-zA-Z0-9]{20,}'),
        'aws': re.compile(r'AKIA[0-9A-Z]{16}'),
        'github': re.compile(r'ghp_[a-zA-Z0-9]{36}'),
        'slack': re.compile(r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{32}'),
    }
    
    # Field names that are always considered secret
    SECRET_FIELDS: Set[str] = {
        'password', 'pwd', 'passwd', 'secret', 'token', 'api_key', 'apikey',
        'access_token', 'refresh_token', 'auth_token', 'bearer_token',
        'private_key', 'client_secret', 'signing_key',
        'telegram_bot_token', 'telegram_chat_id', 'owner_user_id',
        'webapp_api_key', 'stripe_key', 'stripe_secret',
        'aws_access_key', 'aws_secret_key',
        'github_token', 'github_oauth_token',
        'slack_token', 'slack_webhook',
        'openai_api_key', 'anthropic_api_key',
        'database_url', 'db_password', 'db_url',
        'twilio_auth_token', 'sendgrid_api_key', 'mailgun_api_key',
        'recaptcha_secret', 'captcha_token', 'nopecha_api_key',
        'cookie', 'cookies', 'session_id', 'auth_cookie',
    }
    
    @staticmethod
    def mask_value(value: str, length: int = 20) -> str:
        """
        Mask a secret value, keeping only first and last 4 characters.
        
        Args:
            value: Secret value to mask
            length: Total desired display length
            
        Returns:
            Masked string like: "sk_LI...pQ1234"
        """
        if not value or len(value) < 8:
            return "***" * 3
        
        # For very short values, just use asterisks
        if len(value) < 8:
            return "*" * 6
        
        # Show first 4 and last 4, fill middle with asterisks
        start = value[:4]
        end = value[-4:]
        middle_len = max(1, length - 8)
        return f"{start}...{end}"
    
    @classmethod
    def sanitize_string(cls, text: str) -> str:
        """
        Sanitize a string by masking all detected secrets.
        
        Args:
            text: String potentially containing secrets
            
        Returns:
            String with secrets masked
        """
        if not isinstance(text, str):
            return str(text)
        
        result = text
        
        # Apply each pattern
        for pattern_name, pattern in cls.SECRET_PATTERNS.items():
            def replace_func(match):
                groups = match.groups()
                if len(groups) >= 2:
                    # Group 0: prefix, Group 1: secret value
                    prefix = groups[0]
                    secret = groups[1]
                    masked = cls.mask_value(secret)
                    return f"{prefix}={masked}"
                return match.group(0)
            
            result = pattern.sub(replace_func, result)
        
        return result
    
    @classmethod
    def is_secret_field(cls, field_name: str) -> bool:
        """Check if a field name indicates a secret value."""
        return field_name.lower() in cls.SECRET_FIELDS or any(
            secret in field_name.lower() for secret in ['key', 'token', 'secret', 'password', 'pwd']
        )


# ============================================================================
# Secure Representation Utility
# ============================================================================

class SecureRepr:
    """Utility for creating safe string representations of objects with secrets."""
    
    @staticmethod
    def mask_dict(data: Dict[str, Any], mask_fields: Set[str] = None) -> Dict[str, Any]:
        """
        Create a copy of a dict with secret fields masked.
        
        Args:
            data: Dictionary to mask
            mask_fields: Set of field names to mask (defaults to SECRET_FIELDS)
            
        Returns:
            New dict with masked values
        """
        if mask_fields is None:
            mask_fields = SecretMasker.SECRET_FIELDS
        
        result = {}
        for key, value in data.items():
            if key.lower() in mask_fields or SecretMasker.is_secret_field(key):
                if isinstance(value, str):
                    result[key] = SecretMasker.mask_value(value)
                else:
                    result[key] = "***"
            elif isinstance(value, dict):
                result[key] = SecureRepr.mask_dict(value, mask_fields)
            elif isinstance(value, (list, tuple)):
                result[key] = [
                    SecureRepr.mask_dict(item, mask_fields) if isinstance(item, dict) else item
                    for item in value
                ]
            else:
                result[key] = value
        
        return result
    
    @staticmethod
    def safe_repr(obj: Any) -> str:
        """
        Get a safe string representation of an object, masking any secrets.
        
        Args:
            obj: Object to represent
            
        Returns:
            String representation with secrets masked
        """
        try:
            if hasattr(obj, '__dict__'):
                # For custom objects, show class name + masked attributes
                masked = SecureRepr.mask_dict(obj.__dict__)
                attrs = ', '.join(f"{k}={v!r}" for k, v in masked.items())
                return f"{obj.__class__.__name__}({attrs})"
            elif isinstance(obj, dict):
                masked = SecureRepr.mask_dict(obj)
                return repr(masked)
            else:
                return repr(obj)
        except Exception:
            return f"{obj.__class__.__name__}(***)"


# ============================================================================
# Logging Integration
# ============================================================================

class SecretFilteringHandler(logging.Handler):
    """Logging handler that filters secrets from log records."""
    
    def emit(self, record: logging.LogRecord):
        """Process a log record and mask any secrets."""
        # Sanitize message
        if isinstance(record.msg, str):
            record.msg = SecretMasker.sanitize_string(record.msg)
        
        # Sanitize arguments
        if record.args:
            if isinstance(record.args, dict):
                record.args = SecureRepr.mask_dict(record.args)
            elif isinstance(record.args, (list, tuple)):
                record.args = tuple(
                    SecureRepr.mask_dict(arg) if isinstance(arg, dict) else arg
                    for arg in record.args
                )
        
        # Sanitize exception info
        if record.exc_text:
            record.exc_text = SecretMasker.sanitize_string(record.exc_text)


def install_secret_filter(logger_instance: logging.Logger = None):
    """
    Install secret filtering on a logger instance.
    
    Args:
        logger_instance: Logger to filter (defaults to root logger)
    """
    if logger_instance is None:
        logger_instance = logging.getLogger()
    
    # Create and add filter
    handler = SecretFilteringHandler()
    handler.setFormatter(logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    ))
    logger_instance.addHandler(handler)
    logger_instance.info("Secret filtering installed on logger")


# ============================================================================
# Config Object Masking Helper
# ============================================================================

def mask_config_repr(config_obj: Any) -> str:
    """
    Get a safe string representation of a config object.
    
    Useful for dataclass configs like DorkerConfig that have sensitive fields.
    
    Args:
        config_obj: Configuration object
        
    Returns:
        Safe string representation with secrets masked
    """
    try:
        if hasattr(config_obj, '__dataclass_fields__'):
            # For dataclasses, use field names
            from dataclasses import asdict
            config_dict = asdict(config_obj)
        elif hasattr(config_obj, '__dict__'):
            config_dict = config_obj.__dict__
        else:
            return repr(config_obj)
        
        masked = SecureRepr.mask_dict(config_dict)
        return f"{config_obj.__class__.__name__}({masked})"
    except Exception as e:
        logger.debug(f"Error creating masked repr: {e}")
        return f"{config_obj.__class__.__name__}(***)"


# ============================================================================
# Dataclass Enhancement
# ============================================================================

def add_secret_masking_to_dataclass(dataclass_type):
    """
    Enhance a dataclass to automatically mask secrets in __repr__ and __str__.
    
    Usage:
        from dataclasses import dataclass
        
        @dataclass
        class MyConfig:
            api_key: str
            password: str
        
        add_secret_masking_to_dataclass(MyConfig)
        
        config = MyConfig(api_key="sk_live_abc123...", password="secret")
        print(config)  # MyConfig(api_key='sk_li...123', password='***')
    
    Args:
        dataclass_type: Dataclass type to enhance
        
    Returns:
        Enhanced dataclass type
    """
    original_repr = dataclass_type.__repr__
    original_str = dataclass_type.__str__
    
    def masked_repr(self):
        return mask_config_repr(self)
    
    def masked_str(self):
        return mask_config_repr(self)
    
    dataclass_type.__repr__ = masked_repr
    dataclass_type.__str__ = masked_str
    
    return dataclass_type


# ============================================================================
# Unit Tests
# ============================================================================

if __name__ == '__main__':
    print("Testing SecretMasker...")
    
    # Test value masking
    test_key = "sk_live_AbCdEfGhIjKlMnOpQrStUv"
    masked = SecretMasker.mask_value(test_key)
    print(f"  Original: {test_key}")
    print(f"  Masked:   {masked}")
    assert masked == "sk_l...StUv", f"Expected 'sk_l...StUv', got '{masked}'"
    print("  ✓ Value masking OK")
    
    # Test string sanitization
    test_string = 'Config with api_key=sk_live_abc123def456ghi789 and password=MySecretPass123'
    sanitized = SecretMasker.sanitize_string(test_string)
    print(f"\n  Original: {test_string}")
    print(f"  Sanitized: {sanitized}")
    assert 'sk_live_abc123' not in sanitized, "Should not contain original key"
    assert '...' in sanitized, "Should contain ellipsis mask"
    print("  ✓ String sanitization OK")
    
    # Test field detection
    assert SecretMasker.is_secret_field('telegram_bot_token'), "Should detect telegram_bot_token"
    assert SecretMasker.is_secret_field('api_key'), "Should detect api_key"
    assert not SecretMasker.is_secret_field('username'), "Should not detect username"
    print("\n  ✓ Secret field detection OK")
    
    # Test dict masking
    test_dict = {
        'username': 'admin',
        'password': 'MySecretPass123',
        'api_key': 'sk_live_abc123def456',
        'normal_field': 'visible'
    }
    masked_dict = SecureRepr.mask_dict(test_dict)
    print(f"\n  Original dict: {test_dict}")
    print(f"  Masked dict:   {masked_dict}")
    assert masked_dict['username'] == 'admin', "Should preserve non-secret fields"
    assert 'MySecretPass123' not in masked_dict['password'], "Should mask password"
    assert 'abc123' not in masked_dict['api_key'], "Should mask api_key"
    print("  ✓ Dict masking OK")
    
    print("\n✓ All secret masking tests passed!")
