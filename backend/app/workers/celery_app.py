from celery import Celery

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery("spectra")
celery_app.conf.update(
    broker_url=settings.redis_url,
    result_backend=settings.redis_url,
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=4,
    include=[
        "app.workers.signature.suricata_consumer",
        "app.workers.signature.zeek_consumer",
        "app.workers.supervised.scorer",
        "app.workers.unsupervised.scorer",
        "app.workers.graph.scorer",
        "app.workers.ingest.flow_writer",
        "app.workers.fusion.fusion",
        "app.workers.fusion.consumer",
        "app.workers.fusion.publisher",
        "app.workers.rule_worker",
        "app.workers.model_sync",
    ],
    task_routes={
        "app.workers.signature.suricata_consumer.process_suricata_alerts": {"queue": "signature"},
        "app.workers.signature.suricata_consumer.process_suricata_eve": {"queue": "signature"},
        "app.workers.signature.zeek_consumer.process_zeek_notice": {"queue": "signature"},
        "app.workers.supervised.scorer.score_flows": {"queue": "supervised"},
        "app.workers.unsupervised.scorer.score_flows": {"queue": "unsupervised"},
        "app.workers.graph.scorer.score_windows": {"queue": "graph"},
        "app.workers.ingest.flow_writer.flush_flows": {"queue": "ingest"},
        "app.workers.ingest.flow_writer.consume_suricata_eve": {"queue": "ingest"},
        "app.workers.ingest.flow_writer.consume_zeek_conn": {"queue": "ingest"},
        "app.workers.fusion.fusion.fuse_alerts": {"queue": "fusion"},
        "app.workers.fusion.consumer.fuse_alerts": {"queue": "fusion"},
        "app.workers.fusion.publisher.publish_alert": {"queue": "fusion"},
        "app.workers.fusion.publisher.publish_asset_update": {"queue": "fusion"},
        "app.workers.fusion.publisher.publish_model_metric": {"queue": "fusion"},
        "app.workers.rule_worker.deploy_rule_task": {"queue": "rules"},
    },
)
