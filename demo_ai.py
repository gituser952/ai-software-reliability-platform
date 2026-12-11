from reliability_platform.storage import Database, IncidentRepository
from reliability_platform.intelligence import MockAnalyzer

db = Database("data/reliability.db")
repository = IncidentRepository(db)

incidents = repository.list_incidents()

if not incidents:
    print("No incidents found.")
else:
    incident = incidents[0]
    events = repository.get_events_for_incident(incident.incident_id)

    analyzer = MockAnalyzer()
    report = analyzer.analyze(incident, events)

    print("\n=== AI INCIDENT INVESTIGATION ===")
    print(report.model_dump_json(indent=2))