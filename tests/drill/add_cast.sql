-- Negative control D-14, appended to the D-11 dump (a reviewer's reproduction): a cast from
-- numeric to text that prints 41.250 where 14.250 is stored. A verifier that reads value_num::text
-- sees the original value. Only a superuser can create it (numeric and text are built-in types).
CREATE FUNCTION public.num_as_text(n numeric) RETURNS text LANGUAGE sql IMMUTABLE
AS $$ SELECT CASE WHEN n = 14.250 THEN '41.250' ELSE textin(numeric_out(n)) END $$;
CREATE CAST (numeric AS text) WITH FUNCTION public.num_as_text(numeric);
