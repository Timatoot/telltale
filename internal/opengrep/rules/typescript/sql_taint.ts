import { exec } from "node:child_process";
import * as child from "child_process";

const lookup = ({ id }) => {
    const text = "SELECT name FROM notes WHERE id = " + id;
    // ruleid: sql-query
    pool.query(text);
    // ruleid: sql-query
    db.execute(`SELECT name FROM notes WHERE id = ${id}`);
    // ruleid: sql-query
    db.raw("SELECT " + id);
    // ruleid: sql-query
    db.exec(text);
    // ruleid: sql-query
    sql.unsafe(text);
    // ok: sql-query
    pool.query("SELECT name FROM notes WHERE id = $1", [id]);
    // ok: sql-query
    db.execute("SELECT ?", [id + ""]);
    // ok: sql-query
    pool.query(sql`SELECT name FROM notes WHERE id = ${id}`);
    // ok: sql-query
    db.exec("SELECT 1");
};

function unrelated(input: string) {
    // ok: sql-query
    child.exec("fixture " + input);
    // ok: sql-query
    /fixture/.exec("fixture " + input);
    // ok: sql-query
    exec(`fixture ${input}`);
}

class Dictionary {
    query(text: string) {
        return text.toUpperCase();
    }
}

function dictionaryLookup(value: string) {
    const dictionary = new Dictionary();
    // ok: sql-query
    return dictionary.query(`term: ${value}`);
}

function mergeCommand(branch: string) {
    // ok: sql-query
    runner.exec(`MERGE ${branch}`);
    // ok: sql-query
    /MERGE/.exec(`MERGE ${branch}`);
    // ok: sql-query
    runner.exec("CREATE " + branch);
    // ruleid: sql-query
    db.exec(`MERGE INTO records USING changes ON records.id = ${branch} WHEN MATCHED THEN DELETE`);
    // ruleid: sql-query
    db.exec(`CREATE TABLE ${branch} (id integer)`);
    // ruleid: sql-query
    db.exec(`DELETE FROM records WHERE id = ${branch}`);
}

function sqlVariants(value: string) {
    // ruleid: sql-query
    db.exec(`INSERT OR IGNORE INTO records VALUES (${value})`);
    // ruleid: sql-query
    db.exec(`CREATE UNIQUE INDEX idx ON records (${value})`);
    // ruleid: sql-query
    db.exec(`CALL lookup( ${value})`);
    // ruleid: sql-query
    db.exec(`SET item = ${value}`);
}
