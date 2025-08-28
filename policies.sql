-- =====================================================
-- ROW LEVEL SECURITY POLICIES FOR UXBOOST MULTITENANT APP
-- =====================================================

-- =====================================================
-- DOMAIN ANALYSES POLICIES
-- =====================================================

-- Authenticated users can insert analyses
CREATE POLICY "Authenticated users can insert analyses" ON "public"."domain_analyses" 
FOR INSERT WITH CHECK (("auth"."role"() = 'authenticated'::"text"));

-- Authenticated users can update analyses
CREATE POLICY "Authenticated users can update analyses" ON "public"."domain_analyses" 
FOR UPDATE USING (("auth"."role"() = 'authenticated'::"text"));

-- Authenticated users can view analyses
CREATE POLICY "Authenticated users can view analyses" ON "public"."domain_analyses" 
FOR SELECT USING (("auth"."role"() = 'authenticated'::"text"));

-- Users can create analyses for organization projects
CREATE POLICY "Users can create analyses for organization projects" ON "public"."domain_analyses" 
FOR INSERT WITH CHECK (("project_id" IN ( 
    SELECT "projects"."id" 
    FROM "public"."projects" 
    WHERE (("projects"."organization_id")::"text" = "current_setting"('app.organization_id'::"text", true))
)));

-- Users can delete their own analyses
CREATE POLICY "Users can delete their own analyses" ON "public"."domain_analyses" 
FOR DELETE USING ((
    (("user_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'sub'::"text")) 
    AND (("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text"))
));

-- Users can insert their own analyses
CREATE POLICY "Users can insert their own analyses" ON "public"."domain_analyses" 
FOR INSERT WITH CHECK ((
    (("user_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'sub'::"text")) 
    AND (("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text"))
));

-- Users can update their own analyses
CREATE POLICY "Users can update their own analyses" ON "public"."domain_analyses" 
FOR UPDATE USING ((
    (("user_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'sub'::"text")) 
    AND (("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text"))
));

-- Users can view organization analyses
CREATE POLICY "Users can view organization analyses" ON "public"."domain_analyses" 
FOR SELECT USING (("project_id" IN ( 
    SELECT "projects"."id" 
    FROM "public"."projects" 
    WHERE (("projects"."organization_id")::"text" = "current_setting"('app.organization_id'::"text", true))
)));

-- Users can view their own analyses
CREATE POLICY "Users can view their own analyses" ON "public"."domain_analyses" 
FOR SELECT USING ((
    (("user_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'sub'::"text")) 
    OR (("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text"))
));

-- =====================================================
-- WIDGET REQUESTS POLICIES
-- =====================================================

-- Allow widget request tracking
CREATE POLICY "Allow widget request tracking" ON "public"."widget_requests" 
FOR INSERT WITH CHECK (true);

-- Organizations can delete their own widget requests
CREATE POLICY "Organizations can delete their own widget requests" ON "public"."widget_requests" 
FOR DELETE USING (("organization_id" IN ( 
    SELECT "widget_configs"."organization_id" 
    FROM "public"."widget_configs" 
    WHERE (("widget_configs"."widget_id")::"text" = "widget_requests"."widget_id")
)));

-- Organizations can view their own widget requests
CREATE POLICY "Organizations can view their own widget requests" ON "public"."widget_requests" 
FOR SELECT USING (("organization_id" IN ( 
    SELECT "widget_configs"."organization_id" 
    FROM "public"."widget_configs" 
    WHERE (("widget_configs"."widget_id")::"text" = "widget_requests"."widget_id")
)));

-- =====================================================
-- WIDGET LEADS POLICIES
-- =====================================================

-- Organizations can insert their own widget leads
CREATE POLICY "Organizations can insert their own widget leads" ON "public"."widget_leads" 
FOR INSERT WITH CHECK ((("widget_id")::"text" IN ( 
    SELECT "widget_configs"."widget_id" 
    FROM "public"."widget_configs" 
    WHERE (("widget_configs"."organization_id")::"text" = (("current_setting"('app.organization_id'::"text", true))::character varying(255))::"text")
)));

-- Organizations can view their own widget leads
CREATE POLICY "Organizations can view their own widget leads" ON "public"."widget_leads" 
FOR SELECT USING ((("widget_id")::"text" IN ( 
    SELECT "widget_configs"."widget_id" 
    FROM "public"."widget_configs" 
    WHERE (("widget_configs"."organization_id")::"text" = (("current_setting"('app.organization_id'::"text", true))::character varying(255))::"text")
)));

-- =====================================================
-- WIDGET CONFIGS POLICIES
-- =====================================================

-- Organizations can manage their own widget configs
CREATE POLICY "Organizations can manage their own widget configs" ON "public"."widget_configs" 
USING ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));

-- =====================================================
-- WIDGET ANALYTICS POLICIES
-- =====================================================

-- Organizations can manage their own widget analytics
CREATE POLICY "Organizations can manage their own widget analytics" ON "public"."widget_analytics" 
USING ((("organization_id")::"text" = (("current_setting"('app.organization_id'::"text", true))::character varying(255))::"text"));

-- =====================================================
-- WIDGET HOST CONFIGS POLICIES
-- =====================================================

-- Organizations can manage their own widget host configs
CREATE POLICY "Organizations can manage their own widget host configs" ON "public"."widget_host_configs" 
USING ((("widget_id")::"text" IN ( 
    SELECT "widget_configs"."widget_id" 
    FROM "public"."widget_configs" 
    WHERE (("widget_configs"."organization_id")::"text" = (("current_setting"('app.organization_id'::"text", true))::character varying(255))::"text")
)));

-- =====================================================
-- LEADS POLICIES
-- =====================================================

-- Users can insert leads for their organization
CREATE POLICY "Users can insert leads for their organization" ON "public"."leads" 
FOR INSERT WITH CHECK ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));

-- Users can update leads for their organization
CREATE POLICY "Users can update leads for their organization" ON "public"."leads" 
FOR UPDATE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));

-- Users can view leads for their organization
CREATE POLICY "Users can view leads for their organization" ON "public"."leads" 
FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));

-- =====================================================
-- PROJECTS POLICIES
-- =====================================================

-- Users can create projects for their organization
CREATE POLICY "Users can create projects for their organization" ON "public"."projects" 
FOR INSERT WITH CHECK ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- Users can delete organization projects
CREATE POLICY "Users can delete organization projects" ON "public"."projects" 
FOR DELETE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- Users can update organization projects
CREATE POLICY "Users can update organization projects" ON "public"."projects" 
FOR UPDATE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- Users can view organization projects
CREATE POLICY "Users can view organization projects" ON "public"."projects" 
FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- =====================================================
-- SETTINGS POLICIES
-- =====================================================

-- Users can create settings for their organization
CREATE POLICY "Users can create settings for their organization" ON "public"."settings" 
FOR INSERT WITH CHECK ((
    (("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)) 
    AND ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)) OR ("user_id" IS NULL))
));

-- Users can delete their organization settings
CREATE POLICY "Users can delete their organization settings" ON "public"."settings" 
FOR DELETE USING ((
    (("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)) 
    AND ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)) OR ("user_id" IS NULL))
));

-- Users can update their organization settings
CREATE POLICY "Users can update their organization settings" ON "public"."settings" 
FOR UPDATE USING ((
    (("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)) 
    AND ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)) OR ("user_id" IS NULL))
));

-- Users can view their organization settings
CREATE POLICY "Users can view their organization settings" ON "public"."settings" 
FOR SELECT USING ((
    (("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)) 
    AND ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)) OR ("user_id" IS NULL))
));

-- =====================================================
-- INVITATIONS POLICIES
-- =====================================================

-- Users can insert invitation entries for their organization
CREATE POLICY "Users can insert invitation entries for their organization" ON "public"."invitations" 
FOR INSERT WITH CHECK ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));

-- Users can update invitation entries for their organization
CREATE POLICY "Users can update invitation entries for their organization" ON "public"."invitations" 
FOR UPDATE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));

-- Users can view invitation entries for their organization
CREATE POLICY "Users can view invitation entries for their organization" ON "public"."invitations" 
FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));

-- =====================================================
-- WAITLIST POLICIES
-- =====================================================

-- Users can insert waitlist entries for their organization
CREATE POLICY "Users can insert waitlist entries for their organization" ON "public"."waitlist" 
FOR INSERT WITH CHECK ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));

-- Users can update waitlist entries for their organization
CREATE POLICY "Users can update waitlist entries for their organization" ON "public"."waitlist" 
FOR UPDATE USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));

-- Users can view waitlist entries for their organization
CREATE POLICY "Users can view waitlist entries for their organization" ON "public"."waitlist" 
FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text")));

-- =====================================================
-- NOTIFICATIONS POLICIES
-- =====================================================

-- Users can update their notifications
CREATE POLICY "Users can update their notifications" ON "public"."notifications" 
FOR UPDATE USING ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)));

-- Users can view their notifications
CREATE POLICY "Users can view their notifications" ON "public"."notifications" 
FOR SELECT USING ((("user_id")::"text" = "current_setting"('app.user_id'::"text", true)));

-- =====================================================
-- ACTIVITY LOGS POLICIES
-- =====================================================

-- Users can view organization activity logs
CREATE POLICY "Users can view organization activity logs" ON "public"."activity_logs" 
FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- =====================================================
-- USAGE TRACKING POLICIES
-- =====================================================

-- Users can view organization usage
CREATE POLICY "Users can view organization usage" ON "public"."usage_tracking" 
FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- =====================================================
-- WHITE LABEL CONFIGS POLICIES
-- =====================================================

-- Users can delete their organization branding configs
CREATE POLICY "Users can delete their organization branding configs" ON "public"."white_label_configs" 
FOR DELETE USING ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));

-- Users can insert their organization branding configs
CREATE POLICY "Users can insert their organization branding configs" ON "public"."white_label_configs" 
FOR INSERT WITH CHECK ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));

-- Users can manage organization white label configs
CREATE POLICY "Users can manage organization white label configs" ON "public"."white_label_configs" 
USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- Users can update their organization branding configs
CREATE POLICY "Users can update their organization branding configs" ON "public"."white_label_configs" 
FOR UPDATE USING ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));

-- Users can view organization white label configs
CREATE POLICY "Users can view organization white label configs" ON "public"."white_label_configs" 
FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- Users can view their organization branding configs
CREATE POLICY "Users can view their organization branding configs" ON "public"."white_label_configs" 
FOR SELECT USING ((("organization_id")::"text" = (("current_setting"('request.jwt.claims'::"text", true))::json ->> 'org_id'::"text")));

-- =====================================================
-- AUDIT RULES POLICIES
-- =====================================================

-- Users can manage organization audit rules
CREATE POLICY "Users can manage organization audit rules" ON "public"."audit_rules" 
USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- Users can view organization audit rules
CREATE POLICY "Users can view organization audit rules" ON "public"."audit_rules" 
FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- =====================================================
-- REPORT TEMPLATES POLICIES
-- =====================================================

-- Users can manage organization report templates
CREATE POLICY "Users can manage organization report templates" ON "public"."report_templates" 
USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- Users can view organization report templates
CREATE POLICY "Users can view organization report templates" ON "public"."report_templates" 
FOR SELECT USING ((("organization_id")::"text" = "current_setting"('app.organization_id'::"text", true)));

-- =====================================================
-- ENABLE ROW LEVEL SECURITY ON ALL TABLES
-- =====================================================

ALTER TABLE "public"."activity_logs" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."audit_rules" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."domain_analyses" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."invitations" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."leads" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."notifications" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."projects" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."report_templates" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."settings" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."usage_tracking" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."waitlist" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."widget_analytics" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."widget_host_configs" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."widget_leads" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."widget_requests" ENABLE ROW LEVEL SECURITY;