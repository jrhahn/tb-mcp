//! MCP tools. Each call uses the API key of the authenticated user (from the
//! request's `Session`), so ThingsBoard decides what the user may see and do.

use rmcp::{
    ErrorData, ServerHandler,
    handler::server::{router::tool::ToolRouter, tool::Extension, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    schemars::{self, JsonSchema},
    tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tb_client::{Tb, TbError, id_of};
use tb_guard as guard;
use tb_oauth::{Scope, Session};
use uuid::Uuid;

const DRAFT_GROUP: &str = "AI Drafts";
const AI_BUNDLE: &str = "AI generated";
const MAX_PAGE: u32 = 100;
const MAX_POINTS: u32 = 1000;
const MAX_CONFIG_BYTES: usize = 1 << 20;

#[derive(Clone)]
pub struct TbMcp {
    tb: Tb,
    tool_router: ToolRouter<Self>,
}

type ToolResult = Result<CallToolResult, ErrorData>;
type Parts = http::request::Parts;

fn session(parts: &Parts) -> Result<&Session, ErrorData> {
    parts
        .extensions
        .get::<Session>()
        .ok_or_else(|| ErrorData::invalid_request("not authenticated", None))
}

/// Tool-level failures go back to the model as `isError` results it can act on.
fn fail(msg: impl Into<String>) -> ToolResult {
    Ok(CallToolResult::error(vec![ContentBlock::text(msg)]))
}

fn ok(v: Value) -> ToolResult {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        v.to_string(),
    )]))
}

fn reply(r: Result<Value, TbError>) -> ToolResult {
    match r {
        Ok(v) => ok(v),
        Err(e) => fail(e.to_string()),
    }
}

fn uuid(s: &str) -> Result<String, String> {
    Uuid::parse_str(s)
        .map(|u| u.to_string())
        .map_err(|_| format!("'{s}' is not a valid UUID"))
}

fn require_write(s: &Session) -> Result<(), String> {
    match s.scope {
        Scope::Write => Ok(()),
        Scope::Read => Err(
            "This connection is read-only. Reconnect and allow dashboard changes to use this tool."
                .into(),
        ),
    }
}

fn check_code(v: &Value) -> Result<(), String> {
    let hits = guard::scan(v);
    if hits.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Rejected by security policy. These patterns are not allowed in dashboards or widgets \
         (no storage/cookie/token access, no network calls besides ThingsBoard datasources, no dynamic code, \
         no script/iframe tags). Rewrite without them:\n{}",
        hits.join("\n")
    ))
}

fn paging(page: Option<u32>, page_size: Option<u32>) -> [(&'static str, String); 2] {
    [
        ("page", page.unwrap_or(0).to_string()),
        (
            "pageSize",
            page_size.unwrap_or(20).clamp(1, MAX_PAGE).to_string(),
        ),
    ]
}

/// Keep only the given fields of each item in a ThingsBoard page response.
fn slim_page(page: Value, fields: &[&str]) -> Value {
    let pick = |item: &Value| -> Value {
        let mut m = Map::new();
        for f in fields {
            if let Some(v) = item.get(*f) {
                let v = if *f == "id" {
                    v.get("id").cloned().unwrap_or(Value::Null)
                } else {
                    v.clone()
                };
                m.insert((*f).into(), v);
            }
        }
        Value::Object(m)
    };
    json!({
        "data": page.get("data").and_then(Value::as_array).map(|a| a.iter().map(pick).collect::<Vec<_>>()),
        "totalElements": page.get("totalElements"),
        "hasNext": page.get("hasNext"),
    })
}

#[derive(Deserialize, JsonSchema, Clone, Copy)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EntityType {
    Device,
    Asset,
    EntityView,
    Customer,
}

impl EntityType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Device => "DEVICE",
            Self::Asset => "ASSET",
            Self::EntityView => "ENTITY_VIEW",
            Self::Customer => "CUSTOMER",
        }
    }
}

#[derive(Deserialize, JsonSchema)]
pub struct ListEntities {
    /// DEVICE or ASSET
    pub entity_type: EntityType,
    /// Case-insensitive name filter.
    pub text_search: Option<String>,
    /// Device profile / asset type name filter.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub page: Option<u32>,
    /// Max 100, default 20.
    pub page_size: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
pub struct EntityRef {
    pub entity_type: EntityType,
    pub entity_id: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct LatestReq {
    pub entity_type: EntityType,
    pub entity_id: String,
    /// Timeseries keys. Empty = all.
    #[serde(default)]
    pub keys: Vec<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct AttributesReq {
    pub entity_type: EntityType,
    pub entity_id: String,
    /// SERVER_SCOPE, SHARED_SCOPE or CLIENT_SCOPE. Empty = all scopes.
    pub scope: Option<AttrScope>,
    #[serde(default)]
    pub keys: Vec<String>,
}

#[derive(Deserialize, JsonSchema, Clone, Copy)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[allow(clippy::enum_variant_names)] // mirrors ThingsBoard names
pub enum AttrScope {
    ServerScope,
    SharedScope,
    ClientScope,
}

#[derive(Deserialize, JsonSchema, Clone, Copy)]
#[serde(rename_all = "UPPERCASE")]
pub enum Agg {
    None,
    Avg,
    Min,
    Max,
    Sum,
    Count,
}

#[derive(Deserialize, JsonSchema)]
pub struct TimeseriesReq {
    pub entity_type: EntityType,
    pub entity_id: String,
    pub keys: Vec<String>,
    /// Start, epoch milliseconds.
    pub start_ts: i64,
    /// End, epoch milliseconds.
    pub end_ts: i64,
    /// Max points per key, max 1000, default 100.
    pub limit: Option<u32>,
    /// Aggregation, default NONE.
    pub agg: Option<Agg>,
    /// Aggregation bucket in milliseconds (required unless agg is NONE).
    pub interval_ms: Option<i64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct Search {
    pub text_search: Option<String>,
    pub page: Option<u32>,
    /// Max 100, default 20.
    pub page_size: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
pub struct IdReq {
    pub id: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct WidgetTypeReq {
    /// Fully qualified name, e.g. from list_widget_types.
    pub fqn: String,
    /// Include templateHtml/templateCss/controllerScript/resources (large). Use it to learn how a custom widget is built.
    #[serde(default)]
    pub include_code: bool,
}

#[derive(Deserialize, JsonSchema)]
pub struct SaveDashboard {
    /// Omit to create a new draft. Only dashboards in the 'AI Drafts' group can be changed.
    pub dashboard_id: Option<String>,
    pub title: String,
    /// The full ThingsBoard dashboard `configuration` object (widgets, entityAliases, states, timewindow, settings).
    pub configuration: Value,
}

#[derive(Deserialize, JsonSchema)]
pub struct SaveWidgetType {
    /// Omit to create. Only widget types in the 'AI generated' bundle can be changed.
    pub widget_type_id: Option<String>,
    pub name: String,
    /// Optional fqn for a new widget type; ThingsBoard derives one if omitted.
    pub fqn: Option<String>,
    /// Widget descriptor: type, sizeX, sizeY, resources, templateHtml, templateCss, controllerScript,
    /// settingsSchema, dataKeySettingsSchema, defaultConfig (JSON string).
    pub descriptor: Value,
    pub description: Option<String>,
}

#[tool_router]
impl TbMcp {
    pub fn new(tb: Tb) -> Self {
        Self {
            tb,
            tool_router: Self::tool_router(),
        }
    }

    /// Show the connected ThingsBoard user (authority, tenant/customer) and the ThingsBoard base URL.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn whoami(&self, Extension(p): Extension<Parts>) -> ToolResult {
        let s = session(&p)?;
        match self.tb.whoami(&s.key).await {
            Ok(u) => ok(json!({
                "email": u.get("email"), "authority": u.get("authority"),
                "firstName": u.get("firstName"), "lastName": u.get("lastName"),
                "tenantId": u.get("tenantId").and_then(|v| v.get("id")),
                "customerId": u.get("customerId").and_then(|v| v.get("id")),
                "thingsboardUrl": self.tb.base,
                "writeAllowed": s.scope == Scope::Write,
            })),
            Err(e) => fail(e.to_string()),
        }
    }

    /// List devices or assets the user can access.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_entities(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<ListEntities>,
    ) -> ToolResult {
        let s = session(&p)?;
        let path = match r.entity_type {
            EntityType::Device => "/api/user/devices",
            EntityType::Asset => "/api/user/assets",
            _ => return fail("entity_type must be DEVICE or ASSET"),
        };
        let mut q = paging(r.page, r.page_size).to_vec();
        if let Some(t) = r.text_search {
            q.push(("textSearch", t));
        }
        if let Some(t) = r.kind {
            q.push(("type", t));
        }
        reply(
            self.tb
                .get(&s.key, path, &q)
                .await
                .map(|v| slim_page(v, &["id", "name", "type", "label"])),
        )
    }

    /// List timeseries and attribute keys of an entity.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_keys(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<EntityRef>,
    ) -> ToolResult {
        let s = session(&p)?;
        let id = match uuid(&r.entity_id) {
            Ok(id) => id,
            Err(e) => return fail(e),
        };
        let base = format!(
            "/api/plugins/telemetry/{}/{id}/keys",
            r.entity_type.as_str()
        );
        let (ts_path, attr_path) = (format!("{base}/timeseries"), format!("{base}/attributes"));
        let (ts, attrs) = tokio::join!(
            self.tb.get(&s.key, &ts_path, &[]),
            self.tb.get(&s.key, &attr_path, &[]),
        );
        match (ts, attrs) {
            (Ok(t), Ok(a)) => ok(json!({ "timeseries": t, "attributes": a })),
            (Err(e), _) | (_, Err(e)) => fail(e.to_string()),
        }
    }

    /// Latest timeseries values of an entity.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_latest(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<LatestReq>,
    ) -> ToolResult {
        let s = session(&p)?;
        let id = match uuid(&r.entity_id) {
            Ok(id) => id,
            Err(e) => return fail(e),
        };
        let mut q = vec![("useStrictDataTypes", "true".to_string())];
        if !r.keys.is_empty() {
            q.push(("keys", r.keys.join(",")));
        }
        let path = format!(
            "/api/plugins/telemetry/{}/{id}/values/timeseries",
            r.entity_type.as_str()
        );
        reply(self.tb.get(&s.key, &path, &q).await)
    }

    /// Attribute values of an entity.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_attributes(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<AttributesReq>,
    ) -> ToolResult {
        let s = session(&p)?;
        let id = match uuid(&r.entity_id) {
            Ok(id) => id,
            Err(e) => return fail(e),
        };
        let scope = match r.scope {
            None => "",
            Some(AttrScope::ServerScope) => "/SERVER_SCOPE",
            Some(AttrScope::SharedScope) => "/SHARED_SCOPE",
            Some(AttrScope::ClientScope) => "/CLIENT_SCOPE",
        };
        let q: Vec<_> = (!r.keys.is_empty())
            .then(|| ("keys", r.keys.join(",")))
            .into_iter()
            .collect();
        let path = format!(
            "/api/plugins/telemetry/{}/{id}/values/attributes{scope}",
            r.entity_type.as_str()
        );
        reply(self.tb.get(&s.key, &path, &q).await)
    }

    /// Historical timeseries of an entity, optionally aggregated. Max 1000 points per key.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_timeseries(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<TimeseriesReq>,
    ) -> ToolResult {
        let s = session(&p)?;
        let id = match uuid(&r.entity_id) {
            Ok(id) => id,
            Err(e) => return fail(e),
        };
        if r.keys.is_empty() || r.end_ts <= r.start_ts {
            return fail("keys required and end_ts must be after start_ts");
        }
        let limit = r.limit.unwrap_or(100).clamp(1, MAX_POINTS);
        let agg = r.agg.unwrap_or(Agg::None);
        let agg_name = match agg {
            Agg::None => "NONE",
            Agg::Avg => "AVG",
            Agg::Min => "MIN",
            Agg::Max => "MAX",
            Agg::Sum => "SUM",
            Agg::Count => "COUNT",
        };
        let mut q = vec![
            ("keys", r.keys.join(",")),
            ("startTs", r.start_ts.to_string()),
            ("endTs", r.end_ts.to_string()),
            ("limit", limit.to_string()),
            ("agg", agg_name.to_string()),
            ("orderBy", "ASC".to_string()),
            ("useStrictDataTypes", "true".to_string()),
        ];
        if !matches!(agg, Agg::None) {
            // Bound the number of buckets so a query cannot fan out on the ThingsBoard side.
            let min_interval = (r.end_ts - r.start_ts) / i64::from(MAX_POINTS);
            let interval = r.interval_ms.unwrap_or(0).max(min_interval).max(1000);
            q.push(("interval", interval.to_string()));
        }
        let path = format!(
            "/api/plugins/telemetry/{}/{id}/values/timeseries",
            r.entity_type.as_str()
        );
        reply(self.tb.get(&s.key, &path, &q).await)
    }

    /// List dashboards the user can access.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_dashboards(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<Search>,
    ) -> ToolResult {
        let s = session(&p)?;
        let mut q = paging(r.page, r.page_size).to_vec();
        if let Some(t) = r.text_search {
            q.push(("textSearch", t));
        }
        reply(
            self.tb
                .get(&s.key, "/api/user/dashboards", &q)
                .await
                .map(|v| slim_page(v, &["id", "title", "createdTime"])),
        )
    }

    /// Full dashboard JSON (title + configuration). Use good existing dashboards as examples for widget configs.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_dashboard(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<IdReq>,
    ) -> ToolResult {
        let s = session(&p)?;
        let id = match uuid(&r.id) {
            Ok(id) => id,
            Err(e) => return fail(e),
        };
        reply(self.tb.get(&s.key, &format!("/api/dashboard/{id}"), &[]).await.map(|d| {
            json!({ "id": id, "title": d.get("title"), "configuration": d.get("configuration") })
        }))
    }

    /// Search widget types (system, tenant and custom). Returns fqn, name, widgetType and description.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_widget_types(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<Search>,
    ) -> ToolResult {
        let s = session(&p)?;
        let mut q = paging(r.page, r.page_size).to_vec();
        q.push(("fullSearch", "true".into()));
        q.push(("deprecatedFilter", "NOT_DEPRECATED".into()));
        if let Some(t) = r.text_search {
            q.push(("textSearch", t));
        }
        reply(self.tb.get(&s.key, "/api/widgetTypes", &q).await.map(|v| {
            slim_page(
                v,
                &["id", "fqn", "name", "widgetType", "description", "tags"],
            )
        }))
    }

    /// Widget type details: type, size, defaultConfig and settings schema. Build widget configs from defaultConfig.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_widget_type(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<WidgetTypeReq>,
    ) -> ToolResult {
        let s = session(&p)?;
        let w = match self
            .tb
            .get(&s.key, "/api/widgetType", &[("fqn", r.fqn.clone())])
            .await
        {
            Ok(w) => w,
            Err(e) => return fail(e.to_string()),
        };
        let mut d = w.get("descriptor").cloned().unwrap_or(Value::Null);
        if let Some(obj) = d.as_object_mut() {
            if !r.include_code {
                for k in [
                    "templateHtml",
                    "templateCss",
                    "controllerScript",
                    "resources",
                ] {
                    obj.remove(k);
                }
            }
            // defaultConfig is a JSON string inside the descriptor; return it as an object.
            if let Some(parsed) = obj
                .get("defaultConfig")
                .and_then(Value::as_str)
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
            {
                obj.insert("defaultConfig".into(), parsed);
            }
        }
        ok(json!({ "id": id_of(&w), "fqn": w.get("fqn"), "name": w.get("name"), "descriptor": d }))
    }

    /// Create or update a dashboard draft in ThingsBoard. New dashboards go into the 'AI Drafts' group
    /// and are not shared; a human publishes them in ThingsBoard. Custom HTML/JS is allowed but checked.
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = true,
        idempotent_hint = false,
        open_world_hint = false
    ))]
    async fn save_dashboard(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<SaveDashboard>,
    ) -> ToolResult {
        let s = session(&p)?;
        match self.save_dashboard_inner(s, r).await {
            Ok(v) => ok(v),
            Err(e) => fail(e),
        }
    }

    /// Create or update a custom widget type in the tenant's 'AI generated' bundle (tenant admins only).
    #[tool(annotations(
        read_only_hint = false,
        destructive_hint = true,
        idempotent_hint = false,
        open_world_hint = false
    ))]
    async fn save_widget_type(
        &self,
        Extension(p): Extension<Parts>,
        Parameters(r): Parameters<SaveWidgetType>,
    ) -> ToolResult {
        let s = session(&p)?;
        match self.save_widget_type_inner(s, r).await {
            Ok(v) => ok(v),
            Err(e) => fail(e),
        }
    }
}

impl TbMcp {
    async fn save_dashboard_inner(&self, s: &Session, r: SaveDashboard) -> Result<Value, String> {
        require_write(s)?;
        if !r.configuration.is_object() {
            return Err("configuration must be a JSON object".into());
        }
        if r.configuration.to_string().len() > MAX_CONFIG_BYTES || r.title.len() > 255 {
            return Err("dashboard too large (max 1 MiB configuration, 255 chars title)".into());
        }
        check_code(&json!({ "title": r.title, "configuration": r.configuration }))?;

        let key = &s.key;
        let e = |e: TbError| e.to_string();
        let user = self.tb.whoami(key).await.map_err(e)?;
        let group = self
            .tb
            .ensure_group(key, &user, "DASHBOARD", DRAFT_GROUP)
            .await
            .map_err(e)?;

        let saved = match r.dashboard_id {
            None => {
                let body = json!({ "title": r.title, "configuration": r.configuration });
                self.tb
                    .post(
                        key,
                        "/api/dashboard",
                        &[("entityGroupId", group.clone())],
                        &body,
                    )
                    .await
                    .map_err(e)?
            }
            Some(id) => {
                let id = uuid(&id)?;
                // Membership check and load run in parallel; the loaded object is only
                // used (and saved back, keeping ThingsBoard's optimistic-locking `version`)
                // if the dashboard is an AI draft.
                let path = format!("/api/dashboard/{id}");
                let (member, current) = tokio::join!(
                    self.tb.in_group(key, &group, &id),
                    self.tb.get(key, &path, &[]),
                );
                if !member.map_err(e)? {
                    return Err(format!(
                        "Dashboard {id} is not in the '{DRAFT_GROUP}' group. Only AI drafts can be changed; create a new draft instead."
                    ));
                }
                let mut d = current.map_err(e)?;
                d["title"] = json!(r.title);
                d["configuration"] = r.configuration;
                self.tb
                    .post(key, "/api/dashboard", &[], &d)
                    .await
                    .map_err(e)?
            }
        };
        let id = id_of(&saved).unwrap_or_default();
        tracing::info!(grant = %s.grant, dashboard = %id, "dashboard saved");
        Ok(json!({
            "id": id,
            "title": saved.get("title"),
            "group": DRAFT_GROUP,
            "url": format!("{}/dashboards/{id}", self.tb.base),
            "note": "Draft saved. Review it in ThingsBoard before sharing it with anyone."
        }))
    }

    async fn save_widget_type_inner(
        &self,
        s: &Session,
        r: SaveWidgetType,
    ) -> Result<Value, String> {
        require_write(s)?;
        if !r.descriptor.is_object() || r.descriptor.to_string().len() > MAX_CONFIG_BYTES {
            return Err("descriptor must be a JSON object up to 1 MiB".into());
        }
        check_code(
            &json!({ "name": r.name, "descriptor": r.descriptor, "description": r.description }),
        )?;

        let key = &s.key;
        let e = |e: TbError| e.to_string();
        let existing = r.widget_type_id.as_deref().map(uuid).transpose()?;
        // Bundle lookup and loading the existing widget type are independent.
        let (bundle_fqns, current) = tokio::join!(
            async {
                let bundle = self.ai_bundle(key).await?;
                let q = [("widgetsBundleId", bundle.clone())];
                let fqns = self.tb.get(key, "/api/widgetTypeFqns", &q).await?;
                Ok::<_, TbError>((bundle, fqns))
            },
            async {
                match &existing {
                    Some(id) => Some(
                        self.tb
                            .get(key, &format!("/api/widgetType/{id}"), &[])
                            .await,
                    ),
                    None => None,
                }
            },
        );
        let (bundle, fqns) = bundle_fqns.map_err(e)?;
        let mut fqns: Vec<String> = serde_json::from_value(fqns).unwrap_or_default();

        let body = match (existing, current) {
            (Some(id), Some(current)) => {
                let mut w = current.map_err(e)?;
                let fqn = w.get("fqn").and_then(Value::as_str).unwrap_or_default();
                if !fqns.iter().any(|f| f == fqn) {
                    return Err(format!(
                        "Widget type {id} is not in the '{AI_BUNDLE}' bundle and cannot be changed here."
                    ));
                }
                w["name"] = json!(r.name);
                w["descriptor"] = r.descriptor;
                if let Some(d) = r.description {
                    w["description"] = json!(d);
                }
                w
            }
            _ => {
                let mut w = json!({ "name": r.name, "descriptor": r.descriptor, "description": r.description });
                if let Some(f) = r.fqn {
                    w["fqn"] = json!(f);
                }
                w
            }
        };
        let saved = self
            .tb
            .post(key, "/api/widgetType", &[], &body)
            .await
            .map_err(e)?;
        let fqn = saved
            .get("fqn")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if !fqn.is_empty() && !fqns.contains(&fqn) {
            fqns.push(fqn.clone());
            self.tb
                .post(
                    key,
                    &format!("/api/widgetsBundle/{bundle}/widgetTypeFqns"),
                    &[],
                    &json!(fqns),
                )
                .await
                .map_err(e)?;
        }
        tracing::info!(grant = %s.grant, %fqn, "widget type saved");
        Ok(json!({ "id": id_of(&saved), "fqn": fqn, "bundle": AI_BUNDLE }))
    }

    async fn ai_bundle(&self, key: &str) -> Result<String, TbError> {
        let q = [
            ("pageSize", "50".to_string()),
            ("page", "0".to_string()),
            ("textSearch", AI_BUNDLE.to_string()),
            ("tenantOnly", "true".to_string()),
        ];
        let page = self.tb.get(key, "/api/widgetsBundles", &q).await?;
        let found = page
            .get("data")
            .and_then(Value::as_array)
            .and_then(|a| {
                a.iter()
                    .find(|b| b.get("title").and_then(Value::as_str) == Some(AI_BUNDLE))
            })
            .and_then(id_of);
        if let Some(id) = found {
            return Ok(id);
        }
        let b = self
            .tb
            .post(
                key,
                "/api/widgetsBundle",
                &[],
                &json!({ "title": AI_BUNDLE, "description": "Created by tb-mcp" }),
            )
            .await?;
        id_of(&b).ok_or_else(|| TbError {
            status: None,
            message: "widgets bundle without id".into(),
        })
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for TbMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "ThingsBoard tools running with the connected user's own permissions.\n\
             Building dashboards: 1) find entities and keys (list_entities, get_keys); \
             2) pick widgets with list_widget_types and read get_widget_type for defaultConfig; \
             3) optionally copy patterns from a good existing dashboard (get_dashboard); \
             4) save_dashboard with a complete configuration (entityAliases + widgets + states.default.layouts.main). \
             Saved dashboards are drafts in the 'AI Drafts' group; tell the user to review before sharing. \
             Custom HTML/JS is allowed, but access to storage, cookies, tokens, network APIs and dynamic code is rejected.",
        )
    }
}
