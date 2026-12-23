from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.services.policy_engine import evaluate_policy
from app.services.seeder import DEFAULT_POLICIES
from app.models import PolicyRule


def _seeded_memory_session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = Session()
    for name, pattern, action, risk, desc, prio in DEFAULT_POLICIES:
        db.add(
            PolicyRule(
                name=name,
                tool_pattern=pattern,
                action=action,
                risk_level=risk,
                description=desc,
                priority=prio,
                enabled=True,
            )
        )
    db.commit()
    return db


def test_policy_engine_enforces_risk_tiers_and_hard_guards():
    with _seeded_memory_session() as db:
        assert evaluate_policy(db, "db_query_readonly", {"query": "SELECT * FROM users"}).action == "ALLOW"
        assert evaluate_policy(db, "github_list_issues", {"repo": "acme/api"}).action == "ALLOW"

        ddl_eval = evaluate_policy(db, "db_execute_sql", {"query": "DROP TABLE users"})
        assert ddl_eval.action == "REQUIRE_APPROVAL"
        assert ddl_eval.risk_level == "CRITICAL"

        assert evaluate_policy(db, "fs_read_file", {"path": "../../.env"}).action == "DENY"
        assert evaluate_policy(db, "sys_run_command", {"command": "rm -rf /"}).action == "DENY"
