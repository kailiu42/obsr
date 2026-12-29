WITH composition AS (
    SELECT p.id FROM projects p JOIN yocto_projects y ON y.project_id = p.id
    WHERE p.id = $1 AND p.deleted_at IS NULL AND y.role = 'composition'
), package_rules AS (
    SELECT rule.package_name, rule.state, rule.repository, rule.arch, rule.position
    FROM composition c JOIN yocto_package_check_rules rule ON rule.project_id = c.id
    WHERE $3 OR rule.package_name = ANY($2::text[])
), mothers AS (
    SELECT DISTINCT package_name FROM package_rules
), matched AS (
    SELECT mother.package_name
    FROM composition c
    JOIN repositories repo ON repo.project_id = c.id
    JOIN yocto_targets target ON target.repository_id = repo.id
    JOIN yocto_plan_units unit ON unit.plan_id = target.current_plan_id
    JOIN mothers mother ON mother.package_name = split_part(unit.unit, ':', 1)
    GROUP BY mother.package_name
    HAVING count(DISTINCT (unit.layer, unit.recipe_path)) = 1
), rules AS (
    SELECT NULL::text AS package_name, kind, state, repository, arch, position, true AS matched
    FROM composition c JOIN flags f ON f.project_id = c.id
    WHERE f.package_id IS NULL AND f.kind = 'check'
    UNION ALL
    SELECT rule.package_name, 'check', rule.state, rule.repository, rule.arch, rule.position,
           matched.package_name IS NOT NULL
    FROM package_rules rule
    LEFT JOIN matched USING (package_name)
    WHERE matched.package_name IS NULL OR rule.package_name = ANY($2::text[])
)
SELECT rules.package_name AS "package_name?", rules.kind AS "kind?", rules.state AS "state?",
       rules.repository AS "repository?", rules.arch AS "arch?",
       coalesce(rules.matched, false) AS "matched!"
FROM composition LEFT JOIN rules ON true
ORDER BY rules.package_name NULLS FIRST, rules.position, rules.repository NULLS FIRST,
         rules.arch NULLS FIRST;
