// Share exact DDL between the journal writers and the isolated recovery checker.
export const controllerSchema=`CREATE TABLE IF NOT EXISTS lab_controller(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), owner TEXT NOT NULL, operation TEXT NOT NULL,
    started INTEGER NOT NULL
   ) STRICT`;
export const retirementSchema=`CREATE TABLE IF NOT EXISTS main.incident_retirements(
    pairDigest TEXT PRIMARY KEY, journalDigest TEXT UNIQUE NOT NULL,
    challenge TEXT UNIQUE NOT NULL, epoch TEXT UNIQUE NOT NULL,
    recordedAt INTEGER NOT NULL, payload TEXT NOT NULL, signature TEXT NOT NULL
   ) STRICT;
   CREATE TRIGGER IF NOT EXISTS main.retirement_no_replace BEFORE INSERT ON incident_retirements
    WHEN EXISTS(SELECT 1 FROM incident_retirements WHERE pairDigest=NEW.pairDigest
      OR journalDigest=NEW.journalDigest OR challenge=NEW.challenge OR epoch=NEW.epoch)
    BEGIN SELECT RAISE(ABORT,'Duplicate disposition'); END;
   CREATE TRIGGER IF NOT EXISTS main.retirement_no_update BEFORE UPDATE ON incident_retirements
    BEGIN SELECT RAISE(ABORT,'Immutable disposition'); END;
   CREATE TRIGGER IF NOT EXISTS main.retirement_no_delete BEFORE DELETE ON incident_retirements
    BEGIN SELECT RAISE(ABORT,'Immutable disposition'); END;`;
