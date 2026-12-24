from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.services.audit import append_audit_log, verify_audit_chain


def test_audit_chain_empty_linkage_and_tamper_detection():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine)
    Base.metadata.create_all(bind=engine)

    with Session() as db:
        empty_res = verify_audit_chain(db)
        assert empty_res["valid"] is True
        assert empty_res["total_entries"] == 0
        assert empty_res["head_hash"] == "GENESIS"

        e1 = append_audit_log(
            db=db,
            trace_id="tr-1",
            actor="agent",
            client_id="cli",
            tool_name="db_list_tables",
            args_hash="h1",
            policy_decision="ALLOW",
            execution_status="EXECUTED",
            result_summary="ok",
        )
        e2 = append_audit_log(
            db=db,
            trace_id="tr-2",
            actor="reviewer",
            client_id="cli",
            tool_name="db_execute_sql",
            args_hash="h2",
            policy_decision="REQUIRE_APPROVAL",
            execution_status="EXECUTED",
            result_summary="deleted 1 row",
            approval_id="apr-1",
            approver="security-lead",
        )
        assert e2.prev_hash == e1.entry_hash
        assert verify_audit_chain(db)["valid"] is True

        # Tamper with prev_hash linkage on entry 2 -> must detect at id=2
        e2.prev_hash = "0" * 64
        db.commit()
        broken = verify_audit_chain(db)
        assert broken["valid"] is False
        assert broken["broken_at_id"] == e2.id
