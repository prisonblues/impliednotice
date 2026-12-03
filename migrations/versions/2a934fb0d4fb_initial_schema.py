"""Initial schema: sources, checks, snapshots, raw evidence, events and append-only guards

Revision ID: 2a934fb0d4fb
Revises: 
Create Date: 2026-12-02 13:29:38.922436

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '2a934fb0d4fb'
down_revision = None
branch_labels = None
depends_on = None


# Evidence tables are append-only. These guards stop application bugs (or a stray
# manual statement) from rewriting history; the owning role can still drop them, so
# they complement the externally timestamped daily commitments, not replace them.
NO_DELETE_TABLES = (
    'snapshots', 'fetch_runs', 'evidence_blobs', 'evidence_items', 'event_revisions',
    'evidence_anchors', 'observed_keys',
)
NO_UPDATE_TABLES = ('evidence_blobs', 'evidence_items', 'event_revisions')
IMMUTABLE_COLUMNS = {
    'snapshots': ('source_id', 'kind', 'sha256', 'raw_body', 'parsed_json', 'first_seen_at'),
    'fetch_runs': (
        'source_id', 'checked_at', 'target_url', 'outcome', 'http_status', 'snapshot_id',
        'discovery_snapshot_id', 'error_message', 'vantage',
    ),
    'evidence_anchors': (
        'anchor_date', 'window_start', 'window_end', 'snapshot_count', 'prev_commitment_sha256',
        'merkle_root', 'commitment_sha256', 'leaf_entries', 'commitment_version',
        'drand_chain_hash', 'drand_round', 'drand_randomness', 'checklog_blob_id',
    ),
    'observed_keys': ('source_id', 'thumbprint', 'first_seen_at'),
}

GUARD_FUNCTIONS = """
CREATE OR REPLACE FUNCTION in_forbid_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'append-only table %: % is not permitted', TG_TABLE_NAME, TG_OP;
END
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION in_guard_immutable() RETURNS trigger AS $$
DECLARE
    col text;
    changed boolean;
BEGIN
    -- A row may still be completed inside the transaction that inserted it.
    IF OLD.xmin::text = (txid_current() % 4294967296)::text THEN
        RETURN NEW;
    END IF;
    FOREACH col IN ARRAY TG_ARGV LOOP
        EXECUTE format('SELECT ($1).%I IS DISTINCT FROM ($2).%I', col, col)
            INTO changed USING OLD, NEW;
        IF changed THEN
            RAISE EXCEPTION 'append-only table %: column % is immutable', TG_TABLE_NAME, col;
        END IF;
    END LOOP;
    RETURN NEW;
END
$$ LANGUAGE plpgsql;
"""


def _create_append_only_guards():
    op.execute(GUARD_FUNCTIONS)
    for table in NO_DELETE_TABLES:
        op.execute(
            f"CREATE TRIGGER {table}_no_delete BEFORE DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION in_forbid_change()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION in_forbid_change()"
        )
    for table in NO_UPDATE_TABLES:
        op.execute(
            f"CREATE TRIGGER {table}_no_update BEFORE UPDATE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION in_forbid_change()"
        )
    for table, columns in IMMUTABLE_COLUMNS.items():
        column_list = ', '.join(columns)
        args = ', '.join(f"'{c}'" for c in columns)
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OF {column_list} ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION in_guard_immutable({args})"
        )


def _drop_append_only_guards():
    for table in NO_DELETE_TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_delete ON {table}")
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}")
    for table in NO_UPDATE_TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_no_update ON {table}")
    for table in IMMUTABLE_COLUMNS:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_immutable ON {table}")
    op.execute("DROP FUNCTION IF EXISTS in_guard_immutable()")
    op.execute("DROP FUNCTION IF EXISTS in_forbid_change()")


def upgrade():
    op.create_table('collector_requests',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('requested_at', sa.DateTime(), nullable=False),
    sa.Column('requested_by', sa.String(length=128), nullable=True),
    sa.Column('source_slug', sa.String(length=64), nullable=True),
    sa.Column('handled_at', sa.DateTime(), nullable=True),
    sa.Column('result', sa.String(length=256), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('collector_requests', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_collector_requests_handled_at'), ['handled_at'], unique=False)

    op.create_table('evidence_blobs',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('size_bytes', sa.BigInteger(), nullable=False),
    sa.Column('data_zlib', sa.LargeBinary(), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('evidence_blobs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_evidence_blobs_sha256'), ['sha256'], unique=True)

    op.create_table('sources',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('slug', sa.String(length=64), nullable=False),
    sa.Column('name', sa.String(length=128), nullable=False),
    sa.Column('operator', sa.String(length=128), nullable=False),
    sa.Column('feed', sa.String(length=32), nullable=False),
    sa.Column('kind', sa.String(length=32), nullable=False),
    sa.Column('discovery_url', sa.String(length=512), nullable=True),
    sa.Column('jwks_url', sa.String(length=512), nullable=True),
    sa.Column('reference_url', sa.String(length=512), nullable=True),
    sa.Column('coverage_note', sa.Text(), nullable=False),
    sa.Column('min_interval_seconds', sa.Integer(), nullable=False),
    sa.Column('baseline_days_required', sa.Integer(), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('sources', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_sources_feed'), ['feed'], unique=False)
        batch_op.create_index(batch_op.f('ix_sources_slug'), ['slug'], unique=True)

    op.create_table('evidence_anchors',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('anchor_date', sa.String(length=16), nullable=False),
    sa.Column('window_start', sa.DateTime(), nullable=True),
    sa.Column('window_end', sa.DateTime(), nullable=False),
    sa.Column('snapshot_count', sa.Integer(), nullable=False),
    sa.Column('commitment_version', sa.String(length=32), server_default='impliednotice-pit-v1', nullable=False),
    sa.Column('check_count', sa.Integer(), nullable=True),
    sa.Column('checklog_blob_id', sa.Integer(), nullable=True),
    sa.Column('witness_attempts', sa.Integer(), server_default='0', nullable=False),
    sa.Column('witness_checked_at', sa.DateTime(), nullable=True),
    sa.Column('prev_commitment_sha256', sa.String(length=64), nullable=True),
    sa.Column('merkle_root', sa.String(length=64), nullable=False),
    sa.Column('commitment_sha256', sa.String(length=64), nullable=False),
    sa.Column('leaf_entries', sa.JSON(), nullable=False),
    sa.Column('drand_chain_hash', sa.String(length=64), nullable=True),
    sa.Column('drand_round', sa.BigInteger(), nullable=True),
    sa.Column('drand_randomness', sa.String(length=128), nullable=True),
    sa.Column('drand_signature', sa.String(length=256), nullable=True),
    sa.Column('drand_fetched_at', sa.DateTime(), nullable=True),
    sa.Column('drand_verified', sa.Boolean(), server_default='false', nullable=False),
    sa.Column('tsa_url', sa.String(length=256), nullable=True),
    sa.Column('tsa_status', sa.String(length=32), nullable=False),
    sa.Column('tsa_token_b64', sa.Text(), nullable=True),
    sa.Column('tsa_witnesses', sa.JSON(), nullable=True),
    sa.Column('tsa_granted_count', sa.Integer(), server_default='0', nullable=False),
    sa.Column('ots_calendar_url', sa.String(length=256), nullable=True),
    sa.Column('ots_status', sa.String(length=32), nullable=False),
    sa.Column('ots_proof_b64', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.ForeignKeyConstraint(['checklog_blob_id'], ['evidence_blobs.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('evidence_anchors', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_evidence_anchors_anchor_date'), ['anchor_date'], unique=True)
        batch_op.create_index(batch_op.f('ix_evidence_anchors_commitment_sha256'), ['commitment_sha256'], unique=False)
        batch_op.create_index(batch_op.f('ix_evidence_anchors_created_at'), ['created_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_evidence_anchors_merkle_root'), ['merkle_root'], unique=False)

    op.create_table('snapshots',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('source_id', sa.Integer(), nullable=False),
    sa.Column('kind', sa.String(length=32), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('raw_body', sa.Text(), nullable=False),
    sa.Column('body_sha256', sa.String(length=64), nullable=True),
    sa.Column('parsed_json', sa.JSON(), nullable=True),
    sa.Column('key_count', sa.Integer(), nullable=True),
    sa.Column('key_thumbprints', sa.JSON(), nullable=True),
    sa.Column('first_seen_at', sa.DateTime(), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(), nullable=False),
    sa.ForeignKeyConstraint(['source_id'], ['sources.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('source_id', 'kind', 'sha256', name='uq_snapshot_source_kind_sha')
    )
    with op.batch_alter_table('snapshots', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_snapshots_sha256'), ['sha256'], unique=False)
        batch_op.create_index(batch_op.f('ix_snapshots_source_id'), ['source_id'], unique=False)
        batch_op.create_index('ix_snapshots_source_last_seen', ['source_id', 'last_seen_at'], unique=False)

    op.create_table('fetch_runs',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('source_id', sa.Integer(), nullable=False),
    sa.Column('checked_at', sa.DateTime(), nullable=False),
    sa.Column('target_url', sa.String(length=512), nullable=False),
    sa.Column('http_status', sa.Integer(), nullable=True),
    sa.Column('latency_ms', sa.Integer(), nullable=True),
    sa.Column('outcome', sa.String(length=32), nullable=False),
    sa.Column('etag', sa.String(length=256), nullable=True),
    sa.Column('last_modified', sa.String(length=128), nullable=True),
    sa.Column('cache_control', sa.String(length=256), nullable=True),
    sa.Column('cache_max_age', sa.Integer(), nullable=True),
    sa.Column('next_due_at', sa.DateTime(), nullable=True),
    sa.Column('snapshot_id', sa.Integer(), nullable=True),
    sa.Column('discovery_snapshot_id', sa.Integer(), nullable=True),
    sa.Column('error_message', sa.Text(), nullable=True),
    sa.Column('diff_summary', sa.JSON(), nullable=True),
    sa.Column('vantage', sa.String(length=64), nullable=True),
    sa.ForeignKeyConstraint(['discovery_snapshot_id'], ['snapshots.id'], ),
    sa.ForeignKeyConstraint(['snapshot_id'], ['snapshots.id'], ),
    sa.ForeignKeyConstraint(['source_id'], ['sources.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('fetch_runs', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_fetch_runs_checked_at'), ['checked_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_fetch_runs_discovery_snapshot_id'), ['discovery_snapshot_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_fetch_runs_outcome'), ['outcome'], unique=False)
        batch_op.create_index(batch_op.f('ix_fetch_runs_snapshot_id'), ['snapshot_id'], unique=False)
        batch_op.create_index('ix_fetch_runs_source_checked_id', ['source_id', 'checked_at', 'id'], unique=False)
        batch_op.create_index(batch_op.f('ix_fetch_runs_source_id'), ['source_id'], unique=False)
        batch_op.create_index('ix_fetch_runs_source_outcome_checked', ['source_id', 'outcome', 'checked_at'], unique=False)

    op.create_table('observed_keys',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('source_id', sa.Integer(), nullable=False),
    sa.Column('thumbprint', sa.String(length=64), nullable=False),
    sa.Column('kid', sa.String(length=256), nullable=True),
    sa.Column('kty', sa.String(length=32), nullable=False),
    sa.Column('alg', sa.String(length=32), nullable=True),
    sa.Column('use', sa.String(length=32), nullable=True),
    sa.Column('key_size', sa.Integer(), nullable=True),
    sa.Column('curve', sa.String(length=32), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('first_seen_at', sa.DateTime(), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(), nullable=False),
    sa.Column('retired_at', sa.DateTime(), nullable=True),
    sa.Column('missing_since', sa.DateTime(), nullable=True),
    sa.Column('missing_count', sa.Integer(), server_default='0', nullable=False),
    sa.Column('seen_count', sa.Integer(), server_default='1', nullable=False),
    sa.Column('first_snapshot_id', sa.Integer(), nullable=True),
    sa.Column('last_snapshot_id', sa.Integer(), nullable=True),
    sa.Column('jwk_public_json', sa.JSON(), nullable=False),
    sa.ForeignKeyConstraint(['first_snapshot_id'], ['snapshots.id'], ),
    sa.ForeignKeyConstraint(['last_snapshot_id'], ['snapshots.id'], ),
    sa.ForeignKeyConstraint(['source_id'], ['sources.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('source_id', 'thumbprint', name='uq_observed_key_source_thumbprint')
    )
    with op.batch_alter_table('observed_keys', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_observed_keys_source_id'), ['source_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_observed_keys_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_observed_keys_thumbprint'), ['thumbprint'], unique=False)

    op.create_table('events',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('slug', sa.String(length=128), nullable=False),
    sa.Column('source_id', sa.Integer(), nullable=True),
    sa.Column('feed', sa.String(length=32), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('significance', sa.String(length=16), nullable=False),
    sa.Column('title', sa.String(length=256), nullable=False),
    sa.Column('summary', sa.Text(), nullable=False),
    sa.Column('body', sa.Text(), nullable=False),
    sa.Column('uncertainty_note', sa.Text(), nullable=False),
    sa.Column('official_links', sa.JSON(), nullable=False),
    sa.Column('legal_angle', sa.Text(), nullable=False),
    sa.Column('before_snapshot_id', sa.Integer(), nullable=True),
    sa.Column('after_snapshot_id', sa.Integer(), nullable=True),
    sa.Column('fetch_run_id', sa.Integer(), nullable=True),
    sa.Column('diff_data', sa.JSON(), nullable=True),
    sa.Column('observed_at', sa.DateTime(), nullable=False),
    sa.Column('published_at', sa.DateTime(), nullable=True),
    sa.Column('reviewed_by', sa.String(length=128), nullable=True),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.ForeignKeyConstraint(['after_snapshot_id'], ['snapshots.id'], ),
    sa.ForeignKeyConstraint(['before_snapshot_id'], ['snapshots.id'], ),
    sa.ForeignKeyConstraint(['fetch_run_id'], ['fetch_runs.id'], ),
    sa.ForeignKeyConstraint(['source_id'], ['sources.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('events', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_events_feed'), ['feed'], unique=False)
        batch_op.create_index(batch_op.f('ix_events_observed_at'), ['observed_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_events_published_at'), ['published_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_events_slug'), ['slug'], unique=True)
        batch_op.create_index(batch_op.f('ix_events_source_id'), ['source_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_events_status'), ['status'], unique=False)

    op.create_table('evidence_items',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('fetch_run_id', sa.Integer(), nullable=False),
    sa.Column('source_id', sa.Integer(), nullable=False),
    sa.Column('blob_id', sa.Integer(), nullable=False),
    sa.Column('label', sa.String(length=64), nullable=False),
    sa.Column('content_type', sa.String(length=96), nullable=False),
    sa.Column('captured_at', sa.DateTime(), nullable=False),
    sa.Column('meta', sa.JSON(), nullable=True),
    sa.ForeignKeyConstraint(['blob_id'], ['evidence_blobs.id'], ),
    sa.ForeignKeyConstraint(['fetch_run_id'], ['fetch_runs.id'], ),
    sa.ForeignKeyConstraint(['source_id'], ['sources.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('evidence_items', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_evidence_items_blob_id'), ['blob_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_evidence_items_fetch_run_id'), ['fetch_run_id'], unique=False)
        batch_op.create_index('ix_evidence_items_source_captured', ['source_id', 'captured_at'], unique=False)

    op.create_table('event_revisions',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('event_id', sa.Integer(), nullable=False),
    sa.Column('revised_at', sa.DateTime(), nullable=False),
    sa.Column('revised_by', sa.String(length=128), nullable=True),
    sa.Column('action', sa.String(length=32), nullable=False),
    sa.Column('data', sa.JSON(), nullable=False),
    sa.ForeignKeyConstraint(['event_id'], ['events.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('event_revisions', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_event_revisions_event_id'), ['event_id'], unique=False)

    if op.get_context().dialect.name == 'postgresql':
        _create_append_only_guards()


def downgrade():
    if op.get_context().dialect.name == 'postgresql':
        _drop_append_only_guards()

    with op.batch_alter_table('event_revisions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_event_revisions_event_id'))

    op.drop_table('event_revisions')
    with op.batch_alter_table('evidence_items', schema=None) as batch_op:
        batch_op.drop_index('ix_evidence_items_source_captured')
        batch_op.drop_index(batch_op.f('ix_evidence_items_fetch_run_id'))
        batch_op.drop_index(batch_op.f('ix_evidence_items_blob_id'))

    op.drop_table('evidence_items')
    with op.batch_alter_table('events', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_events_status'))
        batch_op.drop_index(batch_op.f('ix_events_source_id'))
        batch_op.drop_index(batch_op.f('ix_events_slug'))
        batch_op.drop_index(batch_op.f('ix_events_published_at'))
        batch_op.drop_index(batch_op.f('ix_events_observed_at'))
        batch_op.drop_index(batch_op.f('ix_events_feed'))

    op.drop_table('events')
    with op.batch_alter_table('observed_keys', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_observed_keys_thumbprint'))
        batch_op.drop_index(batch_op.f('ix_observed_keys_status'))
        batch_op.drop_index(batch_op.f('ix_observed_keys_source_id'))

    op.drop_table('observed_keys')
    with op.batch_alter_table('fetch_runs', schema=None) as batch_op:
        batch_op.drop_index('ix_fetch_runs_source_outcome_checked')
        batch_op.drop_index(batch_op.f('ix_fetch_runs_source_id'))
        batch_op.drop_index('ix_fetch_runs_source_checked_id')
        batch_op.drop_index(batch_op.f('ix_fetch_runs_snapshot_id'))
        batch_op.drop_index(batch_op.f('ix_fetch_runs_outcome'))
        batch_op.drop_index(batch_op.f('ix_fetch_runs_discovery_snapshot_id'))
        batch_op.drop_index(batch_op.f('ix_fetch_runs_checked_at'))

    op.drop_table('fetch_runs')
    with op.batch_alter_table('snapshots', schema=None) as batch_op:
        batch_op.drop_index('ix_snapshots_source_last_seen')
        batch_op.drop_index(batch_op.f('ix_snapshots_source_id'))
        batch_op.drop_index(batch_op.f('ix_snapshots_sha256'))

    op.drop_table('snapshots')
    with op.batch_alter_table('evidence_anchors', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_evidence_anchors_merkle_root'))
        batch_op.drop_index(batch_op.f('ix_evidence_anchors_created_at'))
        batch_op.drop_index(batch_op.f('ix_evidence_anchors_commitment_sha256'))
        batch_op.drop_index(batch_op.f('ix_evidence_anchors_anchor_date'))

    op.drop_table('evidence_anchors')
    with op.batch_alter_table('sources', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_sources_slug'))
        batch_op.drop_index(batch_op.f('ix_sources_feed'))

    op.drop_table('sources')
    with op.batch_alter_table('evidence_blobs', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_evidence_blobs_sha256'))

    op.drop_table('evidence_blobs')
    with op.batch_alter_table('collector_requests', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_collector_requests_handled_at'))

    op.drop_table('collector_requests')
