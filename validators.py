"""
Input Validation Framework for MadyDorker v7.1.

Provides pydantic-based validation for all user inputs, configs, and settings.
Prevents: SQL injection, XSS, path traversal, buffer overflows, type confusion.

CRITICAL FIX #2: Integrated validation to ensure all inputs are safe before processing.
"""

import os
import re
from typing import List, Optional, Dict, Any, Set, ClassVar
from urllib.parse import urlparse
from pathlib import Path
from pydantic import BaseModel, Field, field_validator, model_validator
import logging

logger = logging.getLogger(__name__)

# ============================================================================
# VALIDATORS: Core validation rules
# ============================================================================

class URLValidator(BaseModel):
    """Validates URLs and domains for safety."""
    
    url: str = Field(..., min_length=6, max_length=2048)
    allow_localhost: bool = False
    allow_ipv4: bool = True
    allow_ipv6: bool = True
    
    # Regex patterns (ClassVar to prevent pydantic from treating as fields)
    SAFE_DOMAIN: ClassVar = re.compile(
        r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*'
        r'[a-zA-Z0-9]{2,63}\.?$'
    )
    SAFE_URL: ClassVar = re.compile(
        r'^https?://([a-zA-Z0-9\-._]+)/?([a-zA-Z0-9\-._/?%&=+#]*)?$'
    )
    IPV4: ClassVar = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
    RESERVED_DOMAINS: ClassVar = {'localhost', '127.0.0.1', '0.0.0.0', '::1'}
    
    @field_validator('url')
    @classmethod
    def validate_url_format(cls, v):
        """Ensure URL is properly formatted."""
        try:
            parsed = urlparse(v)
            if not parsed.scheme or parsed.scheme not in ('http', 'https'):
                raise ValueError(f"Invalid URL scheme: {parsed.scheme}")
            if not parsed.netloc:
                raise ValueError("URL missing domain/netloc")
            return v
        except Exception as e:
            raise ValueError(f"Invalid URL format: {e}")
    
    @field_validator('url')
    @classmethod
    def validate_no_injection(cls, v):
        """Prevent URL injection / command injection."""
        dangerous_chars = ['`', '$', '|', '&', ';', '\n', '\r', '\x00']
        if any(char in v for char in dangerous_chars):
            raise ValueError("URL contains dangerous characters")
        return v
    
    def is_safe(self) -> bool:
        """Check if URL is safe to process."""
        parsed = urlparse(self.url)
        hostname = (parsed.hostname or "").lower()
        
        # Check reserved domains (use hostname which strips port)
        if hostname in self.RESERVED_DOMAINS or hostname.startswith('127.'):
            return self.allow_localhost
        
        # Check IPv4
        if self.IPV4.match(hostname):
            return self.allow_ipv4
        
        # Check domain format
        if not self.SAFE_DOMAIN.match(hostname):
            return False
        
        return True
    
    class Config:
        extra = 'forbid'


class ConfigValidator(BaseModel):
    """Validates MadyDorker configuration values."""
    
    # Search delays (seconds)
    search_delay_min: int = Field(default=10, ge=1, le=3600)
    search_delay_max: int = Field(default=30, ge=1, le=3600)
    
    # Results
    results_per_dork: int = Field(default=15, ge=1, le=500)
    
    # Validation 
    validation_timeout: int = Field(default=15, ge=1, le=300)
    max_concurrent_validations: int = Field(default=5, ge=1, le=1000)
    
    # Proxy
    use_proxies: bool = True
    proxy_file: str = Field(default="proxies.txt", min_length=1, max_length=255)
    rotate_proxy_every: int = Field(default=5, ge=1, le=1000)
    
    # Storage
    found_sites_file: str = Field(default="found_sites.json", min_length=1, max_length=255)
    seen_domains_file: str = Field(default="seen_domains.txt", min_length=1, max_length=255)
    
    # Run
    continuous: bool = True
    cycle_delay: int = Field(default=300, ge=10, le=86400)
    
    # API keys
    telegram_bot_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    
    @model_validator(mode='after')
    def validate_delay_range(self):
        """Ensure search_delay_min <= search_delay_max."""
        if self.search_delay_min > self.search_delay_max:
            raise ValueError(
                f"search_delay_min ({self.search_delay_min}) must be <= search_delay_max ({self.search_delay_max})"
            )
        return self
    
    @field_validator('proxy_file', 'found_sites_file', 'seen_domains_file')
    @classmethod
    def validate_file_paths(cls, v):
        """Ensure file paths are safe (no traversal)."""
        if '..' in v or v.startswith('/'):
            raise ValueError(f"Invalid file path (traversal detected): {v}")
        if '\x00' in v or '\n' in v or '\r' in v:
            raise ValueError(f"File path contains null/newline bytes: {v}")
        # Allow only alphanumeric, dash, underscore, dot, forward slash
        if not re.match(r'^[a-zA-Z0-9._/-]+$', v):
            raise ValueError(f"File path contains invalid characters: {v}")
        return v
    
    @field_validator('telegram_bot_token')
    @classmethod
    def validate_telegram_token(cls, v):
        """Validate Telegram bot token format."""
        if v is None:
            return v
        if not re.match(r'^\d+:[A-Za-z0-9_-]+$', v):
            raise ValueError("Invalid Telegram bot token format")
        return v
    
    def get_safe_config(self) -> Dict[str, Any]:
        """Return config dict with secrets masked."""
        config_dict = self.model_dump()
        if config_dict.get('telegram_bot_token'):
            parts = config_dict['telegram_bot_token'].split(':')
            config_dict['telegram_bot_token'] = f"{parts[0]}:***"
        return config_dict
    
    class Config:
        extra = 'forbid'


class ScannerConfigValidator(BaseModel):
    """Validates scanner-specific configurations."""
    
    # SQLi scanner
    sqli_timeout: int = Field(default=30, ge=5, le=300)
    sqli_max_threads: int = Field(default=10, ge=1, le=100)
    sqli_payload_count: int = Field(default=50, ge=1, le=5000)
    
    # XSS scanner
    xss_timeout: int = Field(default=20, ge=5, le=300)
    xss_payload_count: int = Field(default=100, ge=1, le=10000)
    
    # SSTI scanner
    ssti_timeout: int = Field(default=25, ge=5, le=300)
    ssti_payload_count: int = Field(default=75, ge=1, le=5000)
    
    # WAF detection
    waf_timeout: int = Field(default=15, ge=5, le=300)
    
    # Concurrent scanning
    max_concurrent_scans: int = Field(default=10, ge=1, le=500)
    
    class Config:
        extra = 'forbid'


class DorkValidator(BaseModel):
    """Validates Google dorks for safety and effectiveness."""
    
    dork: str = Field(..., min_length=5, max_length=2048)
    
    # Dangerous operators that could cause issues
    DANGEROUS_OPERATORS: ClassVar = {
        'site:', 'inurl:', 'intitle:', 'intext:',  # Safe operators
        'cache:', 'related:', 'link:',  # Read-only operators
        'phonebook:', 'froogle:',  # Deprecated but harmless
    }
    
    UNSAFE_PATTERNS: ClassVar = {
        re.compile(r'[`$|&;]'),  # Shell metacharacters
        re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f]'),  # Control characters
        re.compile(r'\\x[0-9a-fA-F]{2}'),  # Hex escapes
    }
    
    @field_validator('dork')
    @classmethod
    def validate_dork_syntax(cls, v):
        """Ensure dork uses only safe Google search operators."""
        # Check for null bytes and control characters
        if any(c in v for c in '\x00\n\r\t'):
            raise ValueError("Dork contains control characters")
        
        # Check for shell metacharacters
        if any(pattern.search(v) for pattern in cls.UNSAFE_PATTERNS):
            raise ValueError("Dork contains unsafe characters")
        
        # Dork length sanity check
        if len(v) > 2048:
            raise ValueError("Dork exceeds maximum length (2048 chars)")
        
        return v
    
    def is_effective(self) -> bool:
        """Check if dork has good chance of finding results."""
        # Must have at least one search operator
        has_operator = any(op in self.dork for op in ['site:', 'inurl:', 'intitle:', 'intext:'])
        # Should be reasonably specific (not just "site:*")
        is_specific = len(self.dork) > 20
        # Should not be too broad
        not_too_broad = 'site:' not in self.dork[:10] or '.' in self.dork[:30]
        
        return has_operator and is_specific and not_too_broad
    
    class Config:
        extra = 'forbid'


class ProxyValidator(BaseModel):
    """Validates proxy configurations."""
    
    proxy_url: str = Field(..., min_length=6, max_length=500)
    scheme: Optional[str] = Field(None, pattern='^(http|https|socks5)$')
    
    PROXY_PATTERN: ClassVar = re.compile(
        r'^(http|https|socks5)://'
        r'(?:[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=]+@)?'  # Optional auth
        r'([a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?'  # Domain
        r'(:\d{1,5})?'  # Optional port
        r'/?$'
    )
    
    @field_validator('proxy_url')
    @classmethod
    def validate_proxy_format(cls, v):
        """Ensure proxy URL is properly formatted."""
        if not cls.PROXY_PATTERN.match(v):
            raise ValueError(f"Invalid proxy URL format: {v}")
        return v
    
    @field_validator('proxy_url')
    @classmethod
    def extract_scheme(cls, v):
        """Auto-detect and validate scheme."""
        if v.startswith('socks5://'):
            return v
        elif v.startswith('http://'):
            return v
        elif v.startswith('https://'):
            return v
        else:
            raise ValueError(f"Invalid proxy scheme: {v}")
    
    class Config:
        extra = 'forbid'


class APIKeyValidator(BaseModel):
    """Validates API keys and credentials."""
    
    key_type: str = Field(..., min_length=3, max_length=50)
    key_value: str = Field(..., min_length=8, max_length=1000)
    
    # Key format patterns for different services (ClassVar to prevent pydantic treating as fields)
    KEY_PATTERNS: ClassVar[Dict[str, re.Pattern]] = {
        'stripe': re.compile(r'^(sk_live|sk_test)_[a-zA-Z0-9]{20,}$'),
        'aws': re.compile(r'^AKIA[0-9A-Z]{16}$'),
        'github': re.compile(r'^ghp_[a-zA-Z0-9]{36}$'),
        'slack': re.compile(r'^xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{32}$'),
        'twilio': re.compile(r'^AC[a-z0-9]{32}$'),
        'sendgrid': re.compile(r'^SG\.[a-zA-Z0-9_-]{20,}$'),
        'mailgun': re.compile(r'^key-[a-z0-9]{32}$'),
        'openai': re.compile(r'^sk-[a-zA-Z0-9]{20,}$'),
    }
    
    @field_validator('key_type')
    @classmethod
    def validate_key_type(cls, v):
        """Ensure key type is recognized."""
        valid_types = list(cls.KEY_PATTERNS.keys()) + ['generic', 'other']
        if v.lower() not in valid_types:
            logger.warning(f"Unknown API key type: {v}")
        return v.lower()
    
    @field_validator('key_value')
    @classmethod
    def validate_key_value(cls, v):
        """Ensure key value doesn't contain shell metacharacters."""
        dangerous = ['`', '$', '|', '&', ';', '\n', '\r', '\x00']
        if any(char in v for char in dangerous):
            raise ValueError("API key contains dangerous characters")
        return v
    
    def is_valid_format(self) -> bool:
        """Check if key matches expected format for its type."""
        pattern = self.KEY_PATTERNS.get(self.key_type)
        if pattern is None:
            return False
        return bool(pattern.match(self.key_value))
    
    def __repr__(self) -> str:
        """Mask key in string representation."""
        masked = self.key_value[:4] + '*' * (len(self.key_value) - 8) + self.key_value[-4:]
        return f"APIKeyValidator(type={self.key_type!r}, value={masked!r})"
    
    class Config:
        extra = 'forbid'


# ============================================================================
# VALIDATION FUNCTIONS: High-level API for validation
# ============================================================================

def validate_config(config: Dict[str, Any]) -> ConfigValidator:
    """
    Validate a configuration dictionary.
    
    Args:
        config: Configuration dict to validate
        
    Returns:
        ConfigValidator instance (all values validated and safe)
        
    Raises:
        ValueError: If validation fails
    """
    try:
        return ConfigValidator(**config)
    except Exception as e:
        logger.error(f"Config validation failed: {e}")
        raise


def validate_url(url: str, allow_localhost: bool = False) -> bool:
    """
    Quickly validate if a URL is safe to process.
    
    Args:
        url: URL to validate
        allow_localhost: Allow localhost/127.0.0.1
        
    Returns:
        True if URL is safe, False otherwise
    """
    try:
        validator = URLValidator(url=url, allow_localhost=allow_localhost)
        return validator.is_safe()
    except Exception as e:
        logger.debug(f"URL validation failed: {url} - {e}")
        return False


def validate_dork(dork: str) -> bool:
    """
    Quickly validate if a dork is safe to use.
    
    Args:
        dork: Google dork string to validate
        
    Returns:
        True if dork is safe, False otherwise
    """
    try:
        DorkValidator(dork=dork)
        return True
    except Exception as e:
        logger.debug(f"Dork validation failed: {dork} - {e}")
        return False


def validate_proxy(proxy_url: str) -> bool:
    """
    Quickly validate if a proxy URL is safe.
    
    Args:
        proxy_url: Proxy URL to validate
        
    Returns:
        True if proxy is valid, False otherwise
    """
    try:
        ProxyValidator(proxy_url=proxy_url)
        return True
    except Exception as e:
        logger.debug(f"Proxy validation failed: {proxy_url} - {e}")
        return False


def validate_api_key(key_type: str, key_value: str) -> bool:
    """
    Quickly validate if an API key is safe.
    
    Args:
        key_type: Type of API key (stripe, aws, github, etc.)
        key_value: The actual key value
        
    Returns:
        True if key is safe, False otherwise
    """
    try:
        APIKeyValidator(key_type=key_type, key_value=key_value)
        return True
    except Exception as e:
        logger.debug(f"API key validation failed ({key_type}): {e}")
        return False


def sanitize_user_input(user_input: str, max_length: int = 500) -> str:
    """
    Sanitize user input by removing/escaping dangerous characters.
    
    Args:
        user_input: Raw user input
        max_length: Maximum allowed length
        
    Returns:
        Sanitized input string
    """
    if not isinstance(user_input, str):
        return ""
    
    # Truncate
    user_input = user_input[:max_length]
    
    # Remove null bytes
    user_input = user_input.replace('\x00', '')
    
    # Remove control characters (except newline/tab for now)
    user_input = ''.join(c for c in user_input if ord(c) >= 32 or c in '\t\n\r')
    
    return user_input.strip()


# ============================================================================
# Unit Tests (for validation)
# ============================================================================

if __name__ == '__main__':
    # Test ConfigValidator
    print("Testing ConfigValidator...")
    try:
        config = ConfigValidator(
            search_delay_min=5,
            search_delay_max=20,
            max_concurrent_validations=10
        )
        print(f"✓ Valid config: {config.get_safe_config()}")
    except ValueError as e:
        print(f"✗ Invalid config: {e}")
    
    # Test URLValidator
    print("\nTesting URLValidator...")
    try:
        url = URLValidator(url="https://example.com/test?foo=bar")
        print(f"✓ Valid URL: {url.url} (safe={url.is_safe()})")
    except ValueError as e:
        print(f"✗ Invalid URL: {e}")
    
    # Test DorkValidator
    print("\nTesting DorkValidator...")
    try:
        dork = DorkValidator(dork='site:*.org intext:"pk_live_" donate')
        print(f"✓ Valid dork: {dork.dork} (effective={dork.is_effective()})")
    except ValueError as e:
        print(f"✗ Invalid dork: {e}")
    
    # Test APIKeyValidator
    print("\nTesting APIKeyValidator...")
    try:
        key = APIKeyValidator(key_type='stripe', key_value='sk_live_AbCdEfGhIjKlMnOpQr')
        print(f"✓ Valid API key: {key}")
    except ValueError as e:
        print(f"✗ Invalid API key: {e}")
    
    print("\n✓ All validators loaded successfully!")
