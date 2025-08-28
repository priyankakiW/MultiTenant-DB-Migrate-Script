

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;


COMMENT ON SCHEMA "public" IS 'standard public schema';



CREATE EXTENSION IF NOT EXISTS "hypopg" WITH SCHEMA "extensions";






CREATE EXTENSION IF NOT EXISTS "index_advisor" WITH SCHEMA "extensions";






CREATE EXTENSION IF NOT EXISTS "pg_graphql" WITH SCHEMA "graphql";






CREATE EXTENSION IF NOT EXISTS "pg_stat_statements" WITH SCHEMA "extensions";






CREATE EXTENSION IF NOT EXISTS "pgcrypto" WITH SCHEMA "extensions";






CREATE EXTENSION IF NOT EXISTS "supabase_vault" WITH SCHEMA "vault";






CREATE EXTENSION IF NOT EXISTS "uuid-ossp" WITH SCHEMA "extensions";






CREATE OR REPLACE FUNCTION "public"."cleanup_old_widget_requests"() RETURNS "void"
    LANGUAGE "plpgsql"
    AS $$
BEGIN
  DELETE FROM widget_requests 
  WHERE timestamp < NOW() - INTERVAL '30 days';
END;
$$;


ALTER FUNCTION "public"."cleanup_old_widget_requests"() OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."get_current_organization_id"() RETURNS "text"
    LANGUAGE "sql" STABLE
    AS $$
  SELECT current_setting('app.organization_id', true);
$$;


ALTER FUNCTION "public"."get_current_organization_id"() OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."get_current_user_id"() RETURNS "text"
    LANGUAGE "sql" STABLE
    AS $$
  SELECT current_setting('app.user_id', true);
$$;


ALTER FUNCTION "public"."get_current_user_id"() OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."get_org_id"() RETURNS character varying
    LANGUAGE "plpgsql" SECURITY DEFINER
    AS $$
BEGIN
  RETURN current_setting('app.organization_id', true);
END;
$$;


ALTER FUNCTION "public"."get_org_id"() OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."get_org_role"() RETURNS character varying
    LANGUAGE "plpgsql" SECURITY DEFINER
    AS $$
BEGIN
  RETURN current_setting('app.user_role', true);
END;
$$;


ALTER FUNCTION "public"."get_org_role"() OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."get_settings_by_category"("p_org_id" "text", "p_user_id" "text", "p_category" "text") RETURNS TABLE("setting_key" "text", "setting_value" "jsonb", "setting_type" "text")
    LANGUAGE "plpgsql" SECURITY DEFINER
    AS $$
BEGIN
  RETURN QUERY
  SELECT s.setting_key, s.setting_value, s.setting_type
  FROM settings s
  WHERE s.organization_id = p_org_id
    AND s.category = p_category
    AND (s.user_id = p_user_id OR s.user_id IS NULL)
  ORDER BY s.setting_type DESC, s.setting_key;
END;
$$;


ALTER FUNCTION "public"."get_settings_by_category"("p_org_id" "text", "p_user_id" "text", "p_category" "text") OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."get_user_id"() RETURNS character varying
    LANGUAGE "plpgsql" SECURITY DEFINER
    AS $$
BEGIN
  RETURN current_setting('app.user_id', true);
END;
$$;


ALTER FUNCTION "public"."get_user_id"() OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."get_widget_security_stats"("widget_id_param" "text") RETURNS TABLE("total_requests" bigint, "unique_ips" bigint, "blocked_requests" bigint, "avg_risk_score" numeric, "recent_activity" json)
    LANGUAGE "plpgsql"
    AS $$
BEGIN
  RETURN QUERY
  SELECT 
    COUNT(*)::BIGINT as total_requests,
    COUNT(DISTINCT ip_address)::BIGINT as unique_ips,
    COUNT(*) FILTER (WHERE NOT allowed)::BIGINT as blocked_requests,
    ROUND(AVG(risk_score)::NUMERIC, 2) as avg_risk_score,
    COALESCE(
      json_agg(
        json_build_object(
          'timestamp', timestamp,
          'ip_address', ip_address,
          'risk_score', risk_score,
          'allowed', allowed,
          'reason', reason
        ) ORDER BY timestamp DESC
      ) FILTER (WHERE timestamp > NOW() - INTERVAL '24 hours'),
      '[]'::json
    ) as recent_activity
  FROM widget_requests 
  WHERE widget_id = widget_id_param
    AND timestamp > NOW() - INTERVAL '24 hours';
END;
$$;


ALTER FUNCTION "public"."get_widget_security_stats"("widget_id_param" "text") OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."list_organization_tables"() RETURNS TABLE("table_name" "text", "column_name" "text", "data_type" "text")
    LANGUAGE "plpgsql"
    AS $$
BEGIN
  RETURN QUERY
  SELECT 
    t.table_name::TEXT,
    c.column_name::TEXT,
    c.data_type::TEXT
  FROM information_schema.tables t
  JOIN information_schema.columns c ON t.table_name = c.table_name
  WHERE t.table_schema = 'public'
    AND c.column_name LIKE '%organization_id%'
    AND t.table_type = 'BASE TABLE'
  ORDER BY t.table_name, c.column_name;
END;
$$;


ALTER FUNCTION "public"."list_organization_tables"() OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."set_org_context"("org_id" character varying) RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    AS $$
BEGIN
  PERFORM set_config('app.organization_id', org_id, false);
END;
$$;


ALTER FUNCTION "public"."set_org_context"("org_id" character varying) OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."set_organization_context"("org_id" "text", "user_id" "text") RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    AS $$
BEGIN
  -- Set session variables for RLS policies
  PERFORM set_config('app.organization_id', org_id, false);
  PERFORM set_config('app.user_id', user_id, false);
END;
$$;


ALTER FUNCTION "public"."set_organization_context"("org_id" "text", "user_id" "text") OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."set_organization_context"("org_id" character varying, "user_id" character varying) RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    AS $$
BEGIN
  -- Set organization context
  PERFORM set_config('app.organization_id', org_id, false);
  PERFORM set_config('app.user_id', user_id, false);
  
  -- Set user role (default to org:admin for now)
  PERFORM set_config('app.user_role', 'org:admin', false);
  
  -- Log the context setting for debugging
  RAISE NOTICE 'Organization context set: org_id=%, user_id=%, role=org:admin', org_id, user_id;
END;
$$;


ALTER FUNCTION "public"."set_organization_context"("org_id" character varying, "user_id" character varying) OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."upsert_setting"("p_org_id" "text", "p_user_id" "text", "p_setting_key" "text", "p_setting_value" "jsonb", "p_setting_type" "text" DEFAULT 'user'::"text", "p_category" "text" DEFAULT 'general'::"text") RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    AS $$
BEGIN
  INSERT INTO settings (
    organization_id, user_id, setting_key, setting_value, 
    setting_type, category, updated_at
  ) VALUES (
    p_org_id, p_user_id, p_setting_key, p_setting_value, 
    p_setting_type, p_category, NOW()
  )
  ON CONFLICT (organization_id, user_id, setting_key)
  DO UPDATE SET
    setting_value = EXCLUDED.setting_value,
    setting_type = EXCLUDED.setting_type,
    category = EXCLUDED.category,
    updated_at = NOW();
END;
$$;


ALTER FUNCTION "public"."upsert_setting"("p_org_id" "text", "p_user_id" "text", "p_setting_key" "text", "p_setting_value" "jsonb", "p_setting_type" "text", "p_category" "text") OWNER TO "postgres";


CREATE OR REPLACE FUNCTION "public"."verify_rls_policies"() RETURNS TABLE("table_name" "text", "policy_count" integer)
    LANGUAGE "plpgsql"
    AS $$
BEGIN
  RETURN QUERY
  SELECT 
    schemaname || '.' || tablename as table_name,
    COUNT(*) as policy_count
  FROM pg_policies 
  WHERE schemaname = 'public'
  GROUP BY schemaname, tablename
  ORDER BY tablename;
END;
$$;


ALTER FUNCTION "public"."verify_rls_policies"() OWNER TO "postgres";

SET default_tablespace = '';

SET default_table_access_method = "heap";


CREATE TABLE IF NOT EXISTS "public"."activity_logs" (
    "id" "uuid" DEFAULT "extensions"."uuid_generate_v4"() NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "user_id" character varying(255) NOT NULL,
    "action" character varying(100) NOT NULL,
    "resource_type" character varying(50),
    "resource_id" "uuid",
    "metadata" "jsonb",
    "ip_address" "inet",
    "user_agent" "text",
    "created_at" timestamp without time zone DEFAULT "now"()
);


ALTER TABLE "public"."activity_logs" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."audit_rules" (
    "id" "uuid" DEFAULT "extensions"."uuid_generate_v4"() NOT NULL,
    "name" character varying(200) NOT NULL,
    "description" "text",
    "category" character varying(100),
    "criteria" "jsonb" NOT NULL,
    "severity" character varying(20) NOT NULL,
    "is_active" boolean DEFAULT true,
    "organization_id" character varying(255) NOT NULL,
    "created_by" character varying(255) NOT NULL,
    "created_at" timestamp without time zone DEFAULT "now"(),
    "updated_at" timestamp without time zone DEFAULT "now"()
);


ALTER TABLE "public"."audit_rules" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."domain_analyses" (
    "id" "uuid" DEFAULT "extensions"."uuid_generate_v4"() NOT NULL,
    "synthetic_id" character varying(100) NOT NULL,
    "project_id" "uuid",
    "url" character varying(500) NOT NULL,
    "domain" character varying(255) NOT NULL,
    "status" character varying(20) NOT NULL,
    "error" "text",
    "max_pages" integer DEFAULT 100,
    "max_depth" integer DEFAULT 3,
    "include_screenshots" boolean DEFAULT true,
    "analysis_types" "jsonb" NOT NULL,
    "progress" integer DEFAULT 0,
    "result" "jsonb",
    "screenshot_urls" "jsonb",
    "created_by" character varying(255) NOT NULL,
    "created_at" timestamp without time zone DEFAULT "now"(),
    "completed_at" timestamp without time zone,
    "updated_at" timestamp without time zone DEFAULT "now"(),
    "organization_id" character varying(255),
    "user_id" character varying(255),
    "analysis_type" character varying(50) DEFAULT 'standard'::character varying,
    "submitted_at" timestamp with time zone DEFAULT "now"(),
    "crawl_metadata" "jsonb" DEFAULT '{}'::"jsonb",
    "min_pages" integer,
    "depth" integer,
    "notes" "text"
);


ALTER TABLE "public"."domain_analyses" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."invitations" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "email" character varying(255) NOT NULL,
    "name" character varying(255),
    "company" character varying(255),
    "phone" character varying(50),
    "type" character varying(50) DEFAULT 'general'::character varying,
    "status" character varying(20) DEFAULT 'new'::character varying,
    "notes" "text",
    "invited_by" character varying(255),
    "metadata" "jsonb" DEFAULT '{}'::"jsonb",
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"()
);


ALTER TABLE "public"."invitations" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."leads" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "user_id" character varying(255) NOT NULL,
    "email" character varying(255) NOT NULL,
    "name" character varying(255),
    "company" character varying(255),
    "phone" character varying(50),
    "source" character varying(50) DEFAULT 'manual'::character varying NOT NULL,
    "source_details" "jsonb" DEFAULT '{}'::"jsonb",
    "status" character varying(20) DEFAULT 'new'::character varying,
    "notes" "text",
    "metadata" "jsonb" DEFAULT '{}'::"jsonb",
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"()
);


ALTER TABLE "public"."leads" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."notifications" (
    "id" "uuid" DEFAULT "extensions"."uuid_generate_v4"() NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "user_id" character varying(255) NOT NULL,
    "type" character varying(50) NOT NULL,
    "title" character varying(200) NOT NULL,
    "message" "text",
    "data" "jsonb",
    "is_read" boolean DEFAULT false,
    "read_at" timestamp without time zone,
    "created_at" timestamp without time zone DEFAULT "now"()
);


ALTER TABLE "public"."notifications" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."projects" (
    "id" "uuid" DEFAULT "extensions"."uuid_generate_v4"() NOT NULL,
    "name" character varying(200) NOT NULL,
    "description" "text",
    "domain" character varying(255) NOT NULL,
    "status" character varying(20) NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "partner_organization_id" character varying(255),
    "partner_branding" boolean DEFAULT false,
    "branding_options" "jsonb",
    "created_by" character varying(255) NOT NULL,
    "assigned_to" character varying(255),
    "created_at" timestamp without time zone DEFAULT "now"(),
    "updated_at" timestamp without time zone DEFAULT "now"()
);


ALTER TABLE "public"."projects" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."report_templates" (
    "id" "uuid" DEFAULT "extensions"."uuid_generate_v4"() NOT NULL,
    "name" character varying(200) NOT NULL,
    "description" "text",
    "template_type" character varying(50) NOT NULL,
    "config" "jsonb" NOT NULL,
    "is_default" boolean DEFAULT false,
    "organization_id" character varying(255) NOT NULL,
    "created_by" character varying(255) NOT NULL,
    "created_at" timestamp without time zone DEFAULT "now"(),
    "updated_at" timestamp without time zone DEFAULT "now"()
);


ALTER TABLE "public"."report_templates" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."settings" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "user_id" character varying(255),
    "setting_key" character varying(255) NOT NULL,
    "setting_value" "jsonb" NOT NULL,
    "setting_type" character varying(50) DEFAULT 'user'::character varying NOT NULL,
    "category" character varying(100) DEFAULT 'general'::character varying NOT NULL,
    "is_encrypted" boolean DEFAULT false,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"()
);


ALTER TABLE "public"."settings" OWNER TO "postgres";


COMMENT ON TABLE "public"."settings" IS 'Stores user and organization settings with proper RLS policies';



COMMENT ON COLUMN "public"."settings"."setting_type" IS 'user: user-specific, organization: org-wide, system: global';



COMMENT ON COLUMN "public"."settings"."category" IS 'Groups settings by functionality: appearance, notifications, security, api, general';



COMMENT ON COLUMN "public"."settings"."is_encrypted" IS 'Flag for sensitive settings that should be encrypted at rest';



CREATE TABLE IF NOT EXISTS "public"."shared_reports" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "synthetic_id" character varying(32) NOT NULL,
    "shared_by_user_id" character varying(255) NOT NULL,
    "shared_by_organization_id" character varying(255) NOT NULL,
    "recipient_first_name" character varying(100),
    "recipient_last_name" character varying(100),
    "recipient_email" character varying(255) NOT NULL,
    "report_type" character varying(20) NOT NULL,
    "share_url" "text" NOT NULL,
    "email_sent" boolean DEFAULT false,
    "email_sent_at" timestamp with time zone,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"(),
    "status" character varying(20) DEFAULT 'new'::character varying,
    "notes" "text"
);


ALTER TABLE "public"."shared_reports" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."usage_tracking" (
    "id" "uuid" DEFAULT "extensions"."uuid_generate_v4"() NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "user_id" character varying(255) NOT NULL,
    "resource_type" character varying(50) NOT NULL,
    "resource_id" "uuid",
    "quantity" integer DEFAULT 1,
    "metadata" "jsonb",
    "billing_period_start" "date" NOT NULL,
    "billing_period_end" "date" NOT NULL,
    "created_at" timestamp without time zone DEFAULT "now"()
);


ALTER TABLE "public"."usage_tracking" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."waitlist" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "email" character varying(255) NOT NULL,
    "name" character varying(255),
    "company" character varying(255),
    "phone" character varying(50),
    "type" character varying(50) DEFAULT 'general'::character varying,
    "status" character varying(20) DEFAULT 'new'::character varying,
    "notes" "text",
    "metadata" "jsonb" DEFAULT '{}'::"jsonb",
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"()
);


ALTER TABLE "public"."waitlist" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."white_label_configs" (
    "id" "uuid" DEFAULT "extensions"."uuid_generate_v4"() NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "logo_url" character varying(500),
    "primary_color" character varying(7),
    "secondary_color" character varying(7),
    "font_family" character varying(100),
    "custom_domain" character varying(255),
    "custom_email_from" character varying(255),
    "custom_email_from_name" character varying(255),
    "custom_report_template" "text",
    "custom_email_template" "text",
    "is_enabled" boolean DEFAULT false,
    "settings" "jsonb",
    "created_at" timestamp without time zone DEFAULT "now"(),
    "updated_at" timestamp without time zone DEFAULT "now"()
);


ALTER TABLE "public"."white_label_configs" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."widget_analytics" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "widget_id" character varying(255) NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "date" "date" NOT NULL,
    "views" integer DEFAULT 0 NOT NULL,
    "submissions" integer DEFAULT 0 NOT NULL,
    "conversion_rate" numeric(5,2) DEFAULT 0.00 NOT NULL,
    "unique_visitors" integer DEFAULT 0 NOT NULL,
    "bounce_rate" numeric(5,2) DEFAULT 0.00 NOT NULL,
    "avg_time_on_widget" integer DEFAULT 0 NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"()
);


ALTER TABLE "public"."widget_analytics" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."widget_configs" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "organization_id" character varying(255) NOT NULL,
    "user_id" character varying(255) NOT NULL,
    "widget_id" character varying(255) NOT NULL,
    "name" character varying(255) NOT NULL,
    "description" "text",
    "widget_type" character varying(50) DEFAULT 'ux-analyzer'::character varying NOT NULL,
    "configuration" "jsonb" DEFAULT '{}'::"jsonb" NOT NULL,
    "is_active" boolean DEFAULT true NOT NULL,
    "embed_code" "text",
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"(),
    "security_config" "jsonb" DEFAULT '{"allowedDomains": [], "blockedDomains": [], "enableRiskScoring": true, "enableRateLimiting": true, "maxRequestsPerMinute": 10, "enableDomainValidation": true}'::"jsonb",
    "is_public" boolean DEFAULT false,
    "require_authentication" boolean DEFAULT false,
    "max_requests_per_hour" integer DEFAULT 1000
);


ALTER TABLE "public"."widget_configs" OWNER TO "postgres";


CREATE TABLE IF NOT EXISTS "public"."widget_host_configs" (
    "id" integer NOT NULL,
    "widget_id" character varying(255) NOT NULL,
    "host_name" character varying(255) NOT NULL,
    "host_email" character varying(255) NOT NULL,
    "bcc_emails" "text"[] DEFAULT '{}'::"text"[],
    "notification_settings" "jsonb" DEFAULT '{"emailTemplate": "default", "enableAnalysisComplete": true, "enableLeadNotifications": true}'::"jsonb" NOT NULL,
    "domain" character varying(255),
    "api_key" character varying(255),
    "is_active" boolean DEFAULT true NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"()
);


ALTER TABLE "public"."widget_host_configs" OWNER TO "postgres";


CREATE SEQUENCE IF NOT EXISTS "public"."widget_host_configs_id_seq"
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE "public"."widget_host_configs_id_seq" OWNER TO "postgres";


ALTER SEQUENCE "public"."widget_host_configs_id_seq" OWNED BY "public"."widget_host_configs"."id";



CREATE TABLE IF NOT EXISTS "public"."widget_leads" (
    "id" integer NOT NULL,
    "synthetic_id" character varying(255) NOT NULL,
    "actual_synthetic_id" character varying(255),
    "domain" character varying(255) NOT NULL,
    "email" character varying(255) NOT NULL,
    "name" character varying(255),
    "company" character varying(255),
    "phone" character varying(50),
    "custom_fields" "jsonb" DEFAULT '{}'::"jsonb",
    "widget_source" character varying(255) DEFAULT 'unknown'::character varying NOT NULL,
    "widget_id" character varying(255),
    "host_bcc_email" character varying(255),
    "host_notified" boolean DEFAULT false NOT NULL,
    "submitted_at" timestamp with time zone NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "metadata" "jsonb" DEFAULT '{}'::"jsonb",
    "status" character varying(20) DEFAULT 'new'::character varying,
    "notes" "text",
    "organization_id" character varying(255)
);


ALTER TABLE "public"."widget_leads" OWNER TO "postgres";


CREATE SEQUENCE IF NOT EXISTS "public"."widget_leads_id_seq"
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE "public"."widget_leads_id_seq" OWNER TO "postgres";


ALTER SEQUENCE "public"."widget_leads_id_seq" OWNED BY "public"."widget_leads"."id";



CREATE TABLE IF NOT EXISTS "public"."widget_requests" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "widget_id" "text" NOT NULL,
    "organization_id" "text" NOT NULL,
    "ip_address" "inet" NOT NULL,
    "user_agent" "text",
    "referer" "text",
    "domain" "text",
    "risk_score" integer DEFAULT 0,
    "allowed" boolean DEFAULT true,
    "reason" "text",
    "timestamp" timestamp with time zone DEFAULT "now"()
);


ALTER TABLE "public"."widget_requests" OWNER TO "postgres";


ALTER TABLE ONLY "public"."widget_host_configs" ALTER COLUMN "id" SET DEFAULT "nextval"('"public"."widget_host_configs_id_seq"'::"regclass");



ALTER TABLE ONLY "public"."widget_leads" ALTER COLUMN "id" SET DEFAULT "nextval"('"public"."widget_leads_id_seq"'::"regclass");



ALTER TABLE ONLY "public"."activity_logs"
    ADD CONSTRAINT "activity_logs_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."audit_rules"
    ADD CONSTRAINT "audit_rules_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."domain_analyses"
    ADD CONSTRAINT "domain_analyses_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."domain_analyses"
    ADD CONSTRAINT "domain_analyses_synthetic_id_key" UNIQUE ("synthetic_id");



ALTER TABLE ONLY "public"."invitations"
    ADD CONSTRAINT "invitations_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."leads"
    ADD CONSTRAINT "leads_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."notifications"
    ADD CONSTRAINT "notifications_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."projects"
    ADD CONSTRAINT "projects_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."report_templates"
    ADD CONSTRAINT "report_templates_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."settings"
    ADD CONSTRAINT "settings_organization_id_user_id_setting_key_key" UNIQUE ("organization_id", "user_id", "setting_key");



ALTER TABLE ONLY "public"."settings"
    ADD CONSTRAINT "settings_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."shared_reports"
    ADD CONSTRAINT "shared_reports_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."usage_tracking"
    ADD CONSTRAINT "usage_tracking_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."waitlist"
    ADD CONSTRAINT "waitlist_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."white_label_configs"
    ADD CONSTRAINT "white_label_configs_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."widget_analytics"
    ADD CONSTRAINT "widget_analytics_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."widget_analytics"
    ADD CONSTRAINT "widget_analytics_widget_id_date_key" UNIQUE ("widget_id", "date");



ALTER TABLE ONLY "public"."widget_configs"
    ADD CONSTRAINT "widget_configs_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."widget_configs"
    ADD CONSTRAINT "widget_configs_widget_id_key" UNIQUE ("widget_id");



ALTER TABLE ONLY "public"."widget_host_configs"
    ADD CONSTRAINT "widget_host_configs_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."widget_leads"
    ADD CONSTRAINT "widget_leads_pkey" PRIMARY KEY ("id");



ALTER TABLE ONLY "public"."widget_leads"
    ADD CONSTRAINT "widget_leads_synthetic_id_key" UNIQUE ("synthetic_id");



ALTER TABLE ONLY "public"."widget_requests"
    ADD CONSTRAINT "widget_requests_pkey" PRIMARY KEY ("id");



CREATE INDEX "idx_activity_logs_org_id" ON "public"."activity_logs" USING "btree" ("organization_id");



CREATE INDEX "idx_activity_logs_user_id" ON "public"."activity_logs" USING "btree" ("user_id");



CREATE INDEX "idx_audit_rules_org_id" ON "public"."audit_rules" USING "btree" ("organization_id");



CREATE INDEX "idx_domain_analyses_created_at" ON "public"."domain_analyses" USING "btree" ("created_at");



CREATE INDEX "idx_domain_analyses_org_id" ON "public"."domain_analyses" USING "btree" ("organization_id");



CREATE INDEX "idx_domain_analyses_organization_id" ON "public"."domain_analyses" USING "btree" ("organization_id");



CREATE INDEX "idx_domain_analyses_project_id" ON "public"."domain_analyses" USING "btree" ("project_id");



CREATE INDEX "idx_domain_analyses_status" ON "public"."domain_analyses" USING "btree" ("status");



CREATE INDEX "idx_domain_analyses_synthetic_id" ON "public"."domain_analyses" USING "btree" ("synthetic_id");



CREATE INDEX "idx_domain_analyses_user_id" ON "public"."domain_analyses" USING "btree" ("user_id");



CREATE INDEX "idx_invitations_created_at" ON "public"."invitations" USING "btree" ("created_at");



CREATE INDEX "idx_invitations_organization_id" ON "public"."invitations" USING "btree" ("organization_id");



CREATE INDEX "idx_invitations_status" ON "public"."invitations" USING "btree" ("status");



CREATE INDEX "idx_leads_created_at" ON "public"."leads" USING "btree" ("created_at");



CREATE INDEX "idx_leads_organization_id" ON "public"."leads" USING "btree" ("organization_id");



CREATE INDEX "idx_leads_source" ON "public"."leads" USING "btree" ("source");



CREATE INDEX "idx_leads_status" ON "public"."leads" USING "btree" ("status");



CREATE INDEX "idx_notifications_org_id" ON "public"."notifications" USING "btree" ("organization_id");



CREATE INDEX "idx_notifications_user_id" ON "public"."notifications" USING "btree" ("user_id");



CREATE INDEX "idx_projects_org_id" ON "public"."projects" USING "btree" ("organization_id");



CREATE INDEX "idx_projects_organization_id" ON "public"."projects" USING "btree" ("organization_id");



CREATE INDEX "idx_projects_partner_org_id" ON "public"."projects" USING "btree" ("partner_organization_id");



CREATE INDEX "idx_report_templates_org_id" ON "public"."report_templates" USING "btree" ("organization_id");



CREATE INDEX "idx_settings_category" ON "public"."settings" USING "btree" ("category");



CREATE INDEX "idx_settings_key" ON "public"."settings" USING "btree" ("setting_key");



CREATE INDEX "idx_settings_org_id" ON "public"."settings" USING "btree" ("organization_id");



CREATE INDEX "idx_settings_user_id" ON "public"."settings" USING "btree" ("user_id");



CREATE INDEX "idx_shared_reports_created_at" ON "public"."shared_reports" USING "btree" ("created_at");



CREATE INDEX "idx_shared_reports_organization_id" ON "public"."shared_reports" USING "btree" ("shared_by_organization_id");



CREATE INDEX "idx_shared_reports_recipient_email" ON "public"."shared_reports" USING "btree" ("recipient_email");



CREATE INDEX "idx_shared_reports_shared_by_org_id" ON "public"."shared_reports" USING "btree" ("shared_by_organization_id");



CREATE INDEX "idx_shared_reports_shared_by_user_id" ON "public"."shared_reports" USING "btree" ("shared_by_user_id");



CREATE INDEX "idx_shared_reports_status" ON "public"."shared_reports" USING "btree" ("status");



CREATE INDEX "idx_shared_reports_synthetic_id" ON "public"."shared_reports" USING "btree" ("synthetic_id");



CREATE INDEX "idx_usage_tracking_org_id" ON "public"."usage_tracking" USING "btree" ("organization_id");



CREATE INDEX "idx_usage_tracking_user_id" ON "public"."usage_tracking" USING "btree" ("user_id");



CREATE INDEX "idx_waitlist_created_at" ON "public"."waitlist" USING "btree" ("created_at");



CREATE INDEX "idx_waitlist_organization_id" ON "public"."waitlist" USING "btree" ("organization_id");



CREATE INDEX "idx_waitlist_status" ON "public"."waitlist" USING "btree" ("status");



CREATE INDEX "idx_white_label_configs_organization_id" ON "public"."white_label_configs" USING "btree" ("organization_id");



CREATE INDEX "idx_widget_analytics_date" ON "public"."widget_analytics" USING "btree" ("date");



CREATE INDEX "idx_widget_analytics_widget_id" ON "public"."widget_analytics" USING "btree" ("widget_id");



CREATE INDEX "idx_widget_configs_org_id" ON "public"."widget_configs" USING "btree" ("organization_id");



CREATE INDEX "idx_widget_configs_organization_id" ON "public"."widget_configs" USING "btree" ("organization_id");



CREATE INDEX "idx_widget_configs_security" ON "public"."widget_configs" USING "gin" ("security_config");



CREATE INDEX "idx_widget_configs_widget_id" ON "public"."widget_configs" USING "btree" ("widget_id");



CREATE INDEX "idx_widget_host_configs_widget_id" ON "public"."widget_host_configs" USING "btree" ("widget_id");



CREATE INDEX "idx_widget_leads_created_at" ON "public"."widget_leads" USING "btree" ("created_at");



CREATE INDEX "idx_widget_leads_email" ON "public"."widget_leads" USING "btree" ("email");



CREATE INDEX "idx_widget_leads_organization_id" ON "public"."widget_leads" USING "btree" ("organization_id");



CREATE INDEX "idx_widget_leads_status" ON "public"."widget_leads" USING "btree" ("status");



CREATE INDEX "idx_widget_leads_synthetic_id" ON "public"."widget_leads" USING "btree" ("synthetic_id");



CREATE INDEX "idx_widget_leads_widget_id" ON "public"."widget_leads" USING "btree" ("widget_id");



CREATE INDEX "idx_widget_requests_ip_address" ON "public"."widget_requests" USING "btree" ("ip_address");



CREATE INDEX "idx_widget_requests_organization_id" ON "public"."widget_requests" USING "btree" ("organization_id");



CREATE INDEX "idx_widget_requests_timestamp" ON "public"."widget_requests" USING "btree" ("timestamp");



CREATE INDEX "idx_widget_requests_widget_id" ON "public"."widget_requests" USING "btree" ("widget_id");



CREATE INDEX "idx_widget_requests_widget_ip_time" ON "public"."widget_requests" USING "btree" ("widget_id", "ip_address", "timestamp");



ALTER TABLE ONLY "public"."domain_analyses"
    ADD CONSTRAINT "domain_analyses_project_id_fkey" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE CASCADE;



ALTER TABLE ONLY "public"."widget_analytics"
    ADD CONSTRAINT "widget_analytics_widget_id_fkey" FOREIGN KEY ("widget_id") REFERENCES "public"."widget_configs"("widget_id") ON DELETE CASCADE;



ALTER TABLE ONLY "public"."widget_host_configs"
    ADD CONSTRAINT "widget_host_configs_widget_id_fkey" FOREIGN KEY ("widget_id") REFERENCES "public"."widget_configs"("widget_id") ON DELETE CASCADE;



CREATE POLICY "Allow all operations on invitations" ON "public"."invitations" USING (true) WITH CHECK (true);



CREATE POLICY "Allow all operations on projects" ON "public"."projects" USING (true) WITH CHECK (true);



CREATE POLICY "Allow all operations on shared_reports" ON "public"."shared_reports" USING (true) WITH CHECK (true);



CREATE POLICY "Allow all operations on waitlist" ON "public"."waitlist" USING (true) WITH CHECK (true);



CREATE POLICY "Allow all operations on white_label_configs" ON "public"."white_label_configs" USING (true) WITH CHECK (true);



CREATE POLICY "Allow all operations on widget_configs" ON "public"."widget_configs" USING (true) WITH CHECK (true);



CREATE POLICY "Allow all operations on widget_host_configs" ON "public"."widget_host_configs" USING (true) WITH CHECK (true);



CREATE POLICY "Allow all operations on widget_leads" ON "public"."widget_leads" USING (true) WITH CHECK (true);



CREATE POLICY "Allow widget request tracking" ON "public"."widget_requests" FOR INSERT WITH CHECK (true);



CREATE POLICY "Authenticated users can insert analyses" ON "public"."domain_analyses" FOR INSERT WITH CHECK (("auth"."role"() = 'authenticated'::"text"));



CREATE POLICY "Authenticated users can update analyses" ON "public"."domain_analyses" FOR UPDATE USING (("auth"."role"() = 'authenticated'::"text"));



CREATE POLICY "Authenticated users can view analyses" ON "public"."domain_analyses" FOR SELECT USING (("auth"."role"() = 'authenticated'::"text"));



CREATE POLICY "Organizations can delete their own widget requests" ON "public"."widget_requests" FOR DELETE USING (("organization_id" IN ( SELECT "widget_configs"."organization_id"
   FROM "public"."widget_configs"
  WHERE (("widget_configs"."widget_id")::"text" = "widget_requests"."widget_id"))));



CREATE POLICY "Organizations can insert their own widget leads" ON "public"."widget_leads" FOR INSERT WITH CHECK ((("widget_id")::"text" IN ( SELECT "widget_configs"."widget_id"
   FROM "public"."widget_configs"
  WHERE (("widget_configs"."organization_id")::"text" = (("current_setting"('app.organization_id'::"text", true))::character varying(255))::"text"))));



CREATE POLICY "Organizations can manage their own widget analytics" ON "public"."widget_analytics" USING ((("organization_id")::"text" = (("current_setting"('app.organization_id'::"text", true))::character varying(255))::"text"));



CREATE POLICY "Organizations can manage their own widget configs" ON "public"."widget_configs" USING ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));



CREATE POLICY "Organizations can manage their own widget host configs" ON "public"."widget_host_configs" USING ((("widget_id")::"text" IN ( SELECT "widget_configs"."widget_id"
   FROM "public"."widget_configs"
  WHERE (("widget_configs"."organization_id")::"text" = (("current_setting"('app.organization_id'::"text", true))::character varying(255))::"text"))));



CREATE POLICY "Organizations can view their own widget leads" ON "public"."widget_leads" FOR SELECT USING ((("widget_id")::"text" IN ( SELECT "widget_configs"."widget_id"
   FROM "public"."widget_configs"
  WHERE (("widget_configs"."organization_id")::"text" = (("current_setting"('app.organization_id'::"text", true))::character varying(255))::"text"))));



CREATE POLICY "Organizations can view their own widget requests" ON "public"."widget_requests" FOR SELECT USING (("organization_id" IN ( SELECT "widget_configs"."organization_id"
   FROM "public"."widget_configs"
  WHERE (("widget_configs"."widget_id")::"text" = "widget_requests"."widget_id"))));



CREATE POLICY "Users can create analyses for organization projects" ON "public"."domain_analyses" FOR INSERT WITH CHECK (("project_id" IN ( SELECT "projects"."id"
   FROM "public"."projects"
  WHERE (("projects"."organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)))));



CREATE POLICY "Users can create projects for their organization" ON "public"."projects" FOR INSERT WITH CHECK ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can create settings for their organization" ON "public"."settings" FOR INSERT WITH CHECK (((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)) AND ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)) OR ("user_id" IS NULL))));



CREATE POLICY "Users can delete organization projects" ON "public"."projects" FOR DELETE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can delete their organization branding configs" ON "public"."white_label_configs" FOR DELETE USING ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));



CREATE POLICY "Users can delete their organization settings" ON "public"."settings" FOR DELETE USING (((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)) AND ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)) OR ("user_id" IS NULL))));



CREATE POLICY "Users can delete their own analyses" ON "public"."domain_analyses" FOR DELETE USING (((("user_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'sub'::"text")) AND (("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text"))));



CREATE POLICY "Users can insert invitation entries for their organization" ON "public"."invitations" FOR INSERT WITH CHECK ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));



CREATE POLICY "Users can insert leads for their organization" ON "public"."leads" FOR INSERT WITH CHECK ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));



CREATE POLICY "Users can insert their organization branding configs" ON "public"."white_label_configs" FOR INSERT WITH CHECK ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));



CREATE POLICY "Users can insert their own analyses" ON "public"."domain_analyses" FOR INSERT WITH CHECK (((("user_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'sub'::"text")) AND (("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text"))));



CREATE POLICY "Users can insert waitlist entries for their organization" ON "public"."waitlist" FOR INSERT WITH CHECK ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));



CREATE POLICY "Users can manage organization audit rules" ON "public"."audit_rules" USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can manage organization report templates" ON "public"."report_templates" USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can manage organization white label configs" ON "public"."white_label_configs" USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can update invitation entries for their organization" ON "public"."invitations" FOR UPDATE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));



CREATE POLICY "Users can update leads for their organization" ON "public"."leads" FOR UPDATE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));



CREATE POLICY "Users can update organization projects" ON "public"."projects" FOR UPDATE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can update their notifications" ON "public"."notifications" FOR UPDATE USING ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)));



CREATE POLICY "Users can update their organization branding configs" ON "public"."white_label_configs" FOR UPDATE USING ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));



CREATE POLICY "Users can update their organization settings" ON "public"."settings" FOR UPDATE USING (((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)) AND ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)) OR ("user_id" IS NULL))));



CREATE POLICY "Users can update their own analyses" ON "public"."domain_analyses" FOR UPDATE USING (((("user_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'sub'::"text")) AND (("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text"))));



CREATE POLICY "Users can update waitlist entries for their organization" ON "public"."waitlist" FOR UPDATE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));



CREATE POLICY "Users can view invitation entries for their organization" ON "public"."invitations" FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));



CREATE POLICY "Users can view leads for their organization" ON "public"."leads" FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));



CREATE POLICY "Users can view organization activity logs" ON "public"."activity_logs" FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can view organization analyses" ON "public"."domain_analyses" FOR SELECT USING (("project_id" IN ( SELECT "projects"."id"
   FROM "public"."projects"
  WHERE (("projects"."organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)))));



CREATE POLICY "Users can view organization audit rules" ON "public"."audit_rules" FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can view organization projects" ON "public"."projects" FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can view organization report templates" ON "public"."report_templates" FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can view organization usage" ON "public"."usage_tracking" FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can view organization white label configs" ON "public"."white_label_configs" FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));



CREATE POLICY "Users can view their notifications" ON "public"."notifications" FOR SELECT USING ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)));



CREATE POLICY "Users can view their organization branding configs" ON "public"."white_label_configs" FOR SELECT USING ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));



CREATE POLICY "Users can view their organization settings" ON "public"."settings" FOR SELECT USING (((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)) AND ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)) OR ("user_id" IS NULL))));



CREATE POLICY "Users can view their own analyses" ON "public"."domain_analyses" FOR SELECT USING (((("user_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'sub'::"text")) OR (("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text"))));



CREATE POLICY "Users can view waitlist entries for their organization" ON "public"."waitlist" FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));



ALTER TABLE "public"."activity_logs" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."audit_rules" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."domain_analyses" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."invitations" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."leads" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."notifications" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."projects" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."report_templates" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."settings" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."shared_reports" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."usage_tracking" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."waitlist" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."white_label_configs" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."widget_analytics" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."widget_configs" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."widget_host_configs" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."widget_leads" ENABLE ROW LEVEL SECURITY;


ALTER TABLE "public"."widget_requests" ENABLE ROW LEVEL SECURITY;




ALTER PUBLICATION "supabase_realtime" OWNER TO "postgres";


GRANT USAGE ON SCHEMA "public" TO "postgres";
GRANT USAGE ON SCHEMA "public" TO "anon";
GRANT USAGE ON SCHEMA "public" TO "authenticated";
GRANT USAGE ON SCHEMA "public" TO "service_role";





























































































































































































GRANT ALL ON FUNCTION "public"."cleanup_old_widget_requests"() TO "anon";
GRANT ALL ON FUNCTION "public"."cleanup_old_widget_requests"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."cleanup_old_widget_requests"() TO "service_role";



GRANT ALL ON FUNCTION "public"."get_current_organization_id"() TO "anon";
GRANT ALL ON FUNCTION "public"."get_current_organization_id"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."get_current_organization_id"() TO "service_role";



GRANT ALL ON FUNCTION "public"."get_current_user_id"() TO "anon";
GRANT ALL ON FUNCTION "public"."get_current_user_id"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."get_current_user_id"() TO "service_role";



GRANT ALL ON FUNCTION "public"."get_org_id"() TO "anon";
GRANT ALL ON FUNCTION "public"."get_org_id"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."get_org_id"() TO "service_role";



GRANT ALL ON FUNCTION "public"."get_org_role"() TO "anon";
GRANT ALL ON FUNCTION "public"."get_org_role"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."get_org_role"() TO "service_role";



GRANT ALL ON FUNCTION "public"."get_settings_by_category"("p_org_id" "text", "p_user_id" "text", "p_category" "text") TO "anon";
GRANT ALL ON FUNCTION "public"."get_settings_by_category"("p_org_id" "text", "p_user_id" "text", "p_category" "text") TO "authenticated";
GRANT ALL ON FUNCTION "public"."get_settings_by_category"("p_org_id" "text", "p_user_id" "text", "p_category" "text") TO "service_role";



GRANT ALL ON FUNCTION "public"."get_user_id"() TO "anon";
GRANT ALL ON FUNCTION "public"."get_user_id"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."get_user_id"() TO "service_role";



GRANT ALL ON FUNCTION "public"."get_widget_security_stats"("widget_id_param" "text") TO "anon";
GRANT ALL ON FUNCTION "public"."get_widget_security_stats"("widget_id_param" "text") TO "authenticated";
GRANT ALL ON FUNCTION "public"."get_widget_security_stats"("widget_id_param" "text") TO "service_role";



GRANT ALL ON FUNCTION "public"."list_organization_tables"() TO "anon";
GRANT ALL ON FUNCTION "public"."list_organization_tables"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."list_organization_tables"() TO "service_role";



GRANT ALL ON FUNCTION "public"."set_org_context"("org_id" character varying) TO "anon";
GRANT ALL ON FUNCTION "public"."set_org_context"("org_id" character varying) TO "authenticated";
GRANT ALL ON FUNCTION "public"."set_org_context"("org_id" character varying) TO "service_role";



GRANT ALL ON FUNCTION "public"."set_organization_context"("org_id" "text", "user_id" "text") TO "anon";
GRANT ALL ON FUNCTION "public"."set_organization_context"("org_id" "text", "user_id" "text") TO "authenticated";
GRANT ALL ON FUNCTION "public"."set_organization_context"("org_id" "text", "user_id" "text") TO "service_role";



GRANT ALL ON FUNCTION "public"."set_organization_context"("org_id" character varying, "user_id" character varying) TO "anon";
GRANT ALL ON FUNCTION "public"."set_organization_context"("org_id" character varying, "user_id" character varying) TO "authenticated";
GRANT ALL ON FUNCTION "public"."set_organization_context"("org_id" character varying, "user_id" character varying) TO "service_role";



GRANT ALL ON FUNCTION "public"."upsert_setting"("p_org_id" "text", "p_user_id" "text", "p_setting_key" "text", "p_setting_value" "jsonb", "p_setting_type" "text", "p_category" "text") TO "anon";
GRANT ALL ON FUNCTION "public"."upsert_setting"("p_org_id" "text", "p_user_id" "text", "p_setting_key" "text", "p_setting_value" "jsonb", "p_setting_type" "text", "p_category" "text") TO "authenticated";
GRANT ALL ON FUNCTION "public"."upsert_setting"("p_org_id" "text", "p_user_id" "text", "p_setting_key" "text", "p_setting_value" "jsonb", "p_setting_type" "text", "p_category" "text") TO "service_role";



GRANT ALL ON FUNCTION "public"."verify_rls_policies"() TO "anon";
GRANT ALL ON FUNCTION "public"."verify_rls_policies"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."verify_rls_policies"() TO "service_role";
























GRANT ALL ON TABLE "public"."activity_logs" TO "anon";
GRANT ALL ON TABLE "public"."activity_logs" TO "authenticated";
GRANT ALL ON TABLE "public"."activity_logs" TO "service_role";



GRANT ALL ON TABLE "public"."audit_rules" TO "anon";
GRANT ALL ON TABLE "public"."audit_rules" TO "authenticated";
GRANT ALL ON TABLE "public"."audit_rules" TO "service_role";



GRANT ALL ON TABLE "public"."domain_analyses" TO "anon";
GRANT ALL ON TABLE "public"."domain_analyses" TO "authenticated";
GRANT ALL ON TABLE "public"."domain_analyses" TO "service_role";



GRANT ALL ON TABLE "public"."invitations" TO "anon";
GRANT ALL ON TABLE "public"."invitations" TO "authenticated";
GRANT ALL ON TABLE "public"."invitations" TO "service_role";



GRANT ALL ON TABLE "public"."leads" TO "anon";
GRANT ALL ON TABLE "public"."leads" TO "authenticated";
GRANT ALL ON TABLE "public"."leads" TO "service_role";



GRANT ALL ON TABLE "public"."notifications" TO "anon";
GRANT ALL ON TABLE "public"."notifications" TO "authenticated";
GRANT ALL ON TABLE "public"."notifications" TO "service_role";



GRANT ALL ON TABLE "public"."projects" TO "anon";
GRANT ALL ON TABLE "public"."projects" TO "authenticated";
GRANT ALL ON TABLE "public"."projects" TO "service_role";



GRANT ALL ON TABLE "public"."report_templates" TO "anon";
GRANT ALL ON TABLE "public"."report_templates" TO "authenticated";
GRANT ALL ON TABLE "public"."report_templates" TO "service_role";



GRANT ALL ON TABLE "public"."settings" TO "anon";
GRANT ALL ON TABLE "public"."settings" TO "authenticated";
GRANT ALL ON TABLE "public"."settings" TO "service_role";



GRANT ALL ON TABLE "public"."shared_reports" TO "anon";
GRANT ALL ON TABLE "public"."shared_reports" TO "authenticated";
GRANT ALL ON TABLE "public"."shared_reports" TO "service_role";



GRANT ALL ON TABLE "public"."usage_tracking" TO "anon";
GRANT ALL ON TABLE "public"."usage_tracking" TO "authenticated";
GRANT ALL ON TABLE "public"."usage_tracking" TO "service_role";



GRANT ALL ON TABLE "public"."waitlist" TO "anon";
GRANT ALL ON TABLE "public"."waitlist" TO "authenticated";
GRANT ALL ON TABLE "public"."waitlist" TO "service_role";



GRANT ALL ON TABLE "public"."white_label_configs" TO "anon";
GRANT ALL ON TABLE "public"."white_label_configs" TO "authenticated";
GRANT ALL ON TABLE "public"."white_label_configs" TO "service_role";



GRANT ALL ON TABLE "public"."widget_analytics" TO "anon";
GRANT ALL ON TABLE "public"."widget_analytics" TO "authenticated";
GRANT ALL ON TABLE "public"."widget_analytics" TO "service_role";



GRANT ALL ON TABLE "public"."widget_configs" TO "anon";
GRANT ALL ON TABLE "public"."widget_configs" TO "authenticated";
GRANT ALL ON TABLE "public"."widget_configs" TO "service_role";



GRANT ALL ON TABLE "public"."widget_host_configs" TO "anon";
GRANT ALL ON TABLE "public"."widget_host_configs" TO "authenticated";
GRANT ALL ON TABLE "public"."widget_host_configs" TO "service_role";



GRANT ALL ON SEQUENCE "public"."widget_host_configs_id_seq" TO "anon";
GRANT ALL ON SEQUENCE "public"."widget_host_configs_id_seq" TO "authenticated";
GRANT ALL ON SEQUENCE "public"."widget_host_configs_id_seq" TO "service_role";



GRANT ALL ON TABLE "public"."widget_leads" TO "anon";
GRANT ALL ON TABLE "public"."widget_leads" TO "authenticated";
GRANT ALL ON TABLE "public"."widget_leads" TO "service_role";



GRANT ALL ON SEQUENCE "public"."widget_leads_id_seq" TO "anon";
GRANT ALL ON SEQUENCE "public"."widget_leads_id_seq" TO "authenticated";
GRANT ALL ON SEQUENCE "public"."widget_leads_id_seq" TO "service_role";



GRANT ALL ON TABLE "public"."widget_requests" TO "anon";
GRANT ALL ON TABLE "public"."widget_requests" TO "authenticated";
GRANT ALL ON TABLE "public"."widget_requests" TO "service_role";









ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "postgres";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "authenticated";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "service_role";






ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "postgres";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "authenticated";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "service_role";






ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "postgres";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "authenticated";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "service_role";






























RESET ALL;
