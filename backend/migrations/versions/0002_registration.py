"""Đăng ký tài khoản: thêm users.is_approved và chỉ mục email không trùng. Tài khoản đã có được coi là đã duyệt.

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from alembic import op
revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

def upgrade() -> None:
    # ADD COLUMN trực tiếp, không dựng lại bảng users nên không đụng tới dòng nào đang có.
    op.add_column("users", sa.Column("is_approved", sa.Boolean(), server_default="1", nullable=False))
    dup = op.get_bind().execute(sa.text("SELECT lower(email) FROM users WHERE email IS NOT NULL GROUP BY lower(email) HAVING count(*) > 1 LIMIT 1")).first()
    if dup: raise RuntimeError("Có hai tài khoản dùng chung một email. Hãy sửa email trong mục Người dùng rồi nâng cấp lại.")
    op.create_index("uq_users_email_lower", "users", [sa.text("lower(email)")], unique=True)

def downgrade() -> None:
    op.drop_index("uq_users_email_lower", table_name="users")
    op.drop_column("users", "is_approved")
