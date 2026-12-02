import sqlite3, pytest
from securesphere.core import hash_password, verify_password, new_session, Session, connect, record_event

def test_password_hashing_and_constant_time_verify():
    salt, digest = hash_password('Correct Horse Battery 42!')
    assert verify_password('Correct Horse Battery 42!', salt, digest)
    assert not verify_password('wrong password 123', salt, digest)

def test_password_minimum_length():
    with pytest.raises(ValueError): hash_password('short')

def test_session_token_is_opaque_and_hashed():
    token, digest = new_session()
    assert token and token != digest and len(digest) == 64

def test_session_expiry_and_role_guard():
    assert Session(1,'admin',200).active(100)
    assert not Session(1,'admin',100).active(100)
    with pytest.raises(PermissionError): Session(1,'user',200).require_role('admin')

def test_audit_events_are_append_only(tmp_path):
    db=connect(tmp_path/'db.sqlite')
    record_event(db,None,'account.created')
    with pytest.raises(sqlite3.IntegrityError): db.execute("UPDATE audit_events SET event='tampered'")
    with pytest.raises(sqlite3.IntegrityError): db.execute("DELETE FROM audit_events")
