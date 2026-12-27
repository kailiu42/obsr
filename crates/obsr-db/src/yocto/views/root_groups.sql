WITH groups AS (
    SELECT NULLIF(reason -> 'root_unit', 'null'::jsonb) AS root_unit, count(*) AS affected
    FROM yocto_plan_units
    WHERE plan_id = $1 AND reason IS NOT NULL
    GROUP BY 1
)
SELECT groups.root_unit::text, groups.affected,
       NULLIF(root.reason -> 'origin', 'null'::jsonb)::text AS origin
FROM groups
LEFT JOIN yocto_plan_units AS root ON root.plan_id = $1 AND root.unit = (groups.root_unit #>> '{}')
ORDER BY groups.affected DESC, (groups.root_unit #>> '{}') COLLATE "C" ASC NULLS LAST
LIMIT $2;
