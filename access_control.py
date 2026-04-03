"""
Access Control - Authentication and authorization for Telegram bot

Provides:
- User/group whitelisting
- Admin-only commands
- Role-based access control
- Request rate limiting per user
- Session tracking
"""

from typing import List, Dict, Optional, Callable, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import wraps
from enum import Enum
from loguru import logger
import asyncio


class UserRole(Enum):
    """User role levels."""
    ADMIN = 0
    OPERATOR = 1
    USER = 2
    GUEST = 3


@dataclass
class User:
    """User/chat identity."""
    
    id: int
    username: Optional[str] = None
    name: Optional[str] = None
    role: UserRole = UserRole.GUEST
    created_at: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    
    # Rate limiting
    requests_count: int = 0
    requests_today: int = 0
    request_times: List[datetime] = field(default_factory=list)
    blocked_until: Optional[datetime] = None
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def is_admin(self) -> bool:
        """Check if user is admin."""
        return self.role == UserRole.ADMIN
    
    def is_operator(self) -> bool:
        """Check if user is admin or operator."""
        return self.role in [UserRole.ADMIN, UserRole.OPERATOR]
    
    def is_blocked(self) -> bool:
        """Check if user is currently blocked."""
        if self.blocked_until and datetime.now() < self.blocked_until:
            return True
        return False
    
    def update_last_seen(self):
        """Update last seen timestamp."""
        self.last_seen = datetime.now()
    
    def __repr__(self):
        return f"User(id={self.id}, role={self.role.name}, username={self.username})"


class AccessControl:
    """User authentication and authorization."""
    
    def __init__(
        self,
        admin_ids: List[int],
        operator_ids: Optional[List[int]] = None,
        whitelist_groups: Optional[List[int]] = None,
        enable_rate_limiting: bool = True,
        rate_limit_requests: int = 10,
        rate_limit_period: int = 60,
    ):
        """
        Initialize access control.
        
        Args:
            admin_ids: List of admin user IDs
            operator_ids: List of operator user IDs
            whitelist_groups: List of allowed group IDs
            enable_rate_limiting: Enable rate limiting
            rate_limit_requests: Max requests per period
            rate_limit_period: Period in seconds
        """
        self.admin_ids = set(admin_ids)
        self.operator_ids = set(operator_ids or [])
        self.whitelist_groups = set(whitelist_groups or [])
        
        self.enable_rate_limiting = enable_rate_limiting
        self.rate_limit_requests = rate_limit_requests
        self.rate_limit_period = rate_limit_period
        
        # User tracking
        self.users: Dict[int, User] = {}
        self.blocked_users: set = set()
        
        logger.info(
            f"[AccessControl] Initialized ("
            f"admins={len(self.admin_ids)}, "
            f"operators={len(self.operator_ids)}, "
            f"rate_limiting={enable_rate_limiting})"
        )
    
    def register_user(
        self,
        user_id: int,
        username: Optional[str] = None,
        name: Optional[str] = None,
    ) -> User:
        """Register or update user."""
        if user_id in self.users:
            user = self.users[user_id]
            user.update_last_seen()
        else:
            # Determine role
            if user_id in self.admin_ids:
                role = UserRole.ADMIN
            elif user_id in self.operator_ids:
                role = UserRole.OPERATOR
            else:
                role = UserRole.USER
            
            user = User(
                id=user_id,
                username=username,
                name=name,
                role=role,
            )
            
            self.users[user_id] = user
            logger.info(f"[AccessControl] Registered user: {user}")
        
        return user
    
    def get_user(self, user_id: int) -> User:
        """Get user or create if not exists."""
        if user_id not in self.users:
            self.register_user(user_id)
        
        return self.users[user_id]
    
    def is_admin(self, user_id: int) -> bool:
        """Check if user is admin."""
        user = self.get_user(user_id)
        return user.is_admin()
    
    def is_authorized(
        self,
        user_id: int,
        min_role: UserRole = UserRole.USER,
        group_id: Optional[int] = None,
    ) -> bool:
        """
        Check if user is authorized.
        
        Args:
            user_id: User ID
            min_role: Minimum required role
            group_id: Optional group ID to check whitelist
        
        Returns:
            True if authorized
        """
        # Check group whitelist
        if group_id and self.whitelist_groups:
            if group_id not in self.whitelist_groups:
                logger.warning(f"[AccessControl] Group {group_id} not whitelisted")
                return False
        
        # Check user
        user = self.get_user(user_id)
        
        if user.is_blocked():
            logger.warning(f"[AccessControl] User {user_id} is blocked")
            return False
        
        # Check role
        if user.role.value > min_role.value:
            logger.warning(
                f"[AccessControl] User {user_id} insufficient role "
                f"({user.role.name} < {min_role.name})"
            )
            return False
        
        return True
    
    def check_rate_limit(self, user_id: int) -> Tuple[bool, str]:
        """
        Check if user exceeded rate limit.
        
        Returns:
            (allowed, message) tuple
        """
        if not self.enable_rate_limiting:
            return True, "OK"
        
        user = self.get_user(user_id)
        
        # Clean old requests
        cutoff = datetime.now() - timedelta(seconds=self.rate_limit_period)
        user.request_times = [t for t in user.request_times if t > cutoff]
        
        # Check limit
        if len(user.request_times) >= self.rate_limit_requests:
            logger.warning(
                f"[AccessControl] Rate limit exceeded for user {user_id} "
                f"({len(user.request_times)}/{self.rate_limit_requests})"
            )
            
            # Block user for 5 minutes
            user.blocked_until = datetime.now() + timedelta(minutes=5)
            
            return False, f"Rate limit exceeded. Blocked for 5 minutes."
        
        # Record request
        user.request_times.append(datetime.now())
        user.requests_count += 1
        user.requests_today += 1
        
        return True, "OK"
    
    def block_user(self, user_id: int, minutes: int = 5):
        """Block user temporarily."""
        user = self.get_user(user_id)
        user.blocked_until = datetime.now() + timedelta(minutes=minutes)
        
        logger.info(f"[AccessControl] Blocked user {user_id} for {minutes} minutes")
    
    def unblock_user(self, user_id: int):
        """Unblock user."""
        user = self.get_user(user_id)
        user.blocked_until = None
        
        logger.info(f"[AccessControl] Unblocked user {user_id}")
    
    def get_user_stats(self, user_id: int) -> Dict[str, Any]:
        """Get user statistics."""
        user = self.get_user(user_id)
        
        return {
            "id": user.id,
            "username": user.username,
            "name": user.name,
            "role": user.role.name,
            "is_blocked": user.is_blocked(),
            "blocked_until": user.blocked_until.isoformat() if user.blocked_until else None,
            "requests_total": user.requests_count,
            "requests_today": user.requests_today,
            "recent_requests": len(user.request_times),
            "created_at": user.created_at.isoformat(),
            "last_seen": user.last_seen.isoformat(),
        }
    
    def get_all_users_stats(self) -> List[Dict[str, Any]]:
        """Get stats for all users."""
        return [self.get_user_stats(uid) for uid in self.users.keys()]
    
    def print_users(self):
        """Print all registered users."""
        logger.info("[AccessControl] Registered users:")
        for uid, user in self.users.items():
            logger.info(f"  • {user}")


# Decorators for access control

def requires_auth(min_role: UserRole = UserRole.USER):
    """Decorator: Require authentication."""
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        async def wrapper(self, user_id: int, *args, **kwargs):
            if not hasattr(self, 'access_control'):
                logger.error(f"[AccessControl] No access_control in {self}")
                return None
            
            if not self.access_control.is_authorized(user_id, min_role=min_role):
                logger.warning(f"[AccessControl] Unauthorized: {user_id}")
                return {"error": "Unauthorized"}
            
            return await func(self, user_id, *args, **kwargs)
        
        return wrapper
    
    return decorator


def requires_admin(func: Callable) -> Callable:
    """Decorator: Require admin role."""
    return requires_auth(min_role=UserRole.ADMIN)(func)


def rate_limited(func: Callable) -> Callable:
    """Decorator: Apply rate limiting."""
    @wraps(func)
    async def wrapper(self, user_id: int, *args, **kwargs):
        if not hasattr(self, 'access_control'):
            return None
        
        allowed, msg = self.access_control.check_rate_limit(user_id)
        
        if not allowed:
            logger.warning(f"[AccessControl] Rate limited: {user_id}")
            return {"error": msg}
        
        return await func(self, user_id, *args, **kwargs)
    
    return wrapper


# Example usage
if __name__ == "__main__":
    from typing import Tuple
    
    # Create access control
    ac = AccessControl(
        admin_ids=[123456, 789012],
        operator_ids=[345678],
        whitelist_groups=[-1001234567890],
        enable_rate_limiting=True,
        rate_limit_requests=5,
        rate_limit_period=60,
    )
    
    # Register users
    admin = ac.register_user(123456, username="admin", name="Admin User")
    user = ac.register_user(999999, username="user", name="Regular User")
    
    # Test authorization
    print(f"✓ Admin authorized: {ac.is_authorized(123456, UserRole.OPERATOR)}")
    print(f"✓ User authorized: {ac.is_authorized(999999, UserRole.USER)}")
    print(f"✓ User can access admin: {ac.is_authorized(999999, UserRole.ADMIN)}")
    
    # Test rate limiting
    print("\n=== Rate Limiting ===")
    for i in range(7):
        allowed, msg = ac.check_rate_limit(999999)
        print(f"Request {i+1}: {msg}")
    
    # Print stats
    print("\n=== User Stats ===")
    print(f"User: {ac.get_user_stats(999999)}")
