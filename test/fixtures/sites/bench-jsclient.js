"use strict";

// v3 M5 JS code intelligence fixture. The page loads ONE minified-style
// bundle assembled at runtime from the module strings below (no third-party
// code is committed): an axios-like client (instance with baseURL), a fetch
// wrapper with a base constant (Conduit style), an OpenAPI-generated-like
// service, a webpack chunk with an export map, GraphQL documents (tagged
// array, Relay-like artifact, DocumentNode) and precision decoys (router
// config, docs link, i18n key, XML namespace lookup, static asset).
// On load the page calls a few endpoints ("called"); the rest exist only in
// code ("in code only") and must never be requested by the scanner.
//
// TRUTH lists every API call in the bundle (templates use {} for any
// parameter) and the GraphQL operations.

const { html, js, json, send } = require("../server");

const MODULES = [
  // axios-like client library (minified shim)
  'var Ax={create:function(c){var b=c.baseURL||"";function q(m,u,d){return fetch(b+u,{method:m,headers:{"content-type":"application/json"},body:d?JSON.stringify(d):void 0}).then(function(r){return r.json()})}return{get:function(u){return q("GET",u)},post:function(u,d){return q("POST",u,d)},delete:function(u){return q("DELETE",u)}}}};',
  'var Ac=Ax.create({baseURL:"/api/v1"});function me(){return Ac.get("/me")}function placeOrder(t,n){return Ac.post("/orders",{item:t,qty:n})}function endSession(t){return Ac.delete("/sessions/"+t)}',
  // fetch wrapper with a base constant (Conduit)
  'var api="/api";function rq(p,o){return fetch(api+p,Object.assign({headers:{"x-requested-with":"fetch"}},o)).then(function(r){return r.json()})}function feed(){return rq("/articles/feed")}function follow(u){return rq("/profiles/"+encodeURIComponent(u)+"/follow",{method:"POST"})}function unfollow(u){return rq("/profiles/"+encodeURIComponent(u)+"/follow",{method:"DELETE"})}',
  // OpenAPI-generated-like client (request(OpenAPI, descriptor))
  'var OpenAPI={BASE:""};function request(c,o){var u=c.BASE+o.url.replace(/{(\\w+)}/g,function(m,k){return encodeURIComponent(o.path[k])});var q=o.query?"?"+Object.keys(o.query).filter(function(k){return o.query[k]!=null}).map(function(k){return k+"="+encodeURIComponent(o.query[k])}).join("&"):"";return fetch(u+q,{method:o.method,body:o.body?JSON.stringify(o.body):void 0}).then(function(r){return r.json()})}',
  'class PetsService{static listPets(e){return request(OpenAPI,{method:"GET",url:"/api/v3/pets",query:{limit:e.limit,tag:e.tag},errors:{400:"Bad Request"}})}static createPet(e){return request(OpenAPI,{method:"POST",url:"/api/v3/pets",body:e.requestBody,mediaType:"application/json"})}static getPetById(e){return request(OpenAPI,{method:"GET",url:"/api/v3/pets/{petId}",path:{petId:e.petId},errors:{404:"Not Found"}})}static updatePet(e){return request(OpenAPI,{method:"PUT",url:"/api/v3/pets/{petId}",path:{petId:e.petId},body:e.requestBody})}static deletePet(e){return request(OpenAPI,{method:"DELETE",url:"/api/v3/pets/{petId}",path:{petId:e.petId}})}}',
  // webpack chunk with an export map (never executed: no webpack runtime)
  '(self.webpackChunkapp=self.webpackChunkapp||[]).push([[179],{501:(e,t,n)=>{n.d(t,{B2:()=>s,Tt:()=>a});const r=n(77);function s(e,t){return(0,r.AC)({relativeUrl:e,method:"POST",body:JSON.stringify(t)})}function a(e,t){return(0,r.AC)({relativeUrl:e,method:"GET",params:t})}},502:(e,t,n)=>{var o=n(501);const c={logParam:e=>(0,o.B2)("api/v2/runs/log-param",e),getRun:e=>(0,o.Tt)("api/v2/runs/get",e)};t.c=c}}]);',
  // GraphQL: tagged-template array, Relay-like artifact, DocumentNode
  'var Viewer=["\\n  query Viewer($first: Int) {\\n    viewer {\\n      login\\n      repos(first: $first) { totalCount }\\n    }\\n  }\\n"];',
  'var StarNode={fragment:{kind:"Fragment"},operation:{kind:"Operation",selections:[{kind:"LinkedField",name:"repository",concreteType:"Repository",selections:[{kind:"ScalarField",name:"stargazerCount"},{kind:"ScalarField",name:"viewerHasStarred"}]}]},params:{cacheID:"9f1c0e",id:null,metadata:{},name:"StarMutation",operationKind:"mutation",text:"mutation StarMutation($id: ID!) { addStar(input: {starrableId: $id}) { clientMutationId } }"}};',
  'var RepoIssues={kind:"Document",definitions:[{kind:"OperationDefinition",operation:"query",name:{kind:"Name",value:"RepoIssues"},variableDefinitions:[{kind:"VariableDefinition",variable:{kind:"Variable",name:{kind:"Name",value:"owner"}},type:{kind:"NonNullType",type:{kind:"NamedType",name:{kind:"Name",value:"String"}}}}],selectionSet:{kind:"SelectionSet",selections:[{kind:"Field",name:{kind:"Name",value:"repository"}}]}}]};',
  'function gqlPost(d,v){return fetch("/graphql",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({query:d,variables:v})})}',
  // decoys: router config, docs link, i18n key, XML namespace lookup, static asset
  'var routes=[{path:"/api/docs",element:null},{path:"/v1/*",children:[]}];var links=[{url:"https://docs.jsclient.test/guide/",title:"Guide"}];function t(k){return k}var saveLabel=t("common/save");var nsMap=new Map([["svg","https://www.w3.org/2000/svg"]]);function ns(k){return nsMap.get("https://www.w3.org/2000/svg")}',
  // what the page actually does on load
  'window.addEventListener("load",function(){me();feed();PetsService.listPets({limit:5});fetch("/graphql?operationName=Viewer&variables=%7B%7D");gqlPost("query Ping { ping }",{});fetch("/static/logo.svg")});',
];

// A newline between modules keeps one statement boundary per module, like a
// minifier's output with its line wrapping.
const BUNDLE = () => "/*! app bundle (synthetic) */\n" + MODULES.join("\n") + "\n";

const TRUTH = {
  endpoints: [
    { method: "GET", template: "/api/v1/me", called: true },
    { method: "POST", template: "/api/v1/orders", called: false, body: ["item", "qty"] },
    { method: "DELETE", template: "/api/v1/sessions/{}", called: false },
    { method: "GET", template: "/api/articles/feed", called: true },
    { method: "POST", template: "/api/profiles/{}/follow", called: false, op: "follow" },
    { method: "DELETE", template: "/api/profiles/{}/follow", called: false, op: "unfollow" },
    { method: "GET", template: "/api/v3/pets", called: true, op: "listPets", query: ["limit", "tag"] },
    { method: "POST", template: "/api/v3/pets", called: false, op: "createPet" },
    { method: "GET", template: "/api/v3/pets/{}", called: false, op: "getPetById" },
    { method: "PUT", template: "/api/v3/pets/{}", called: false, op: "updatePet" },
    { method: "DELETE", template: "/api/v3/pets/{}", called: false, op: "deletePet" },
    { method: "POST", template: "api/v2/runs/log-param", called: false, op: "logParam" },
    { method: "GET", template: "api/v2/runs/get", called: false, op: "getRun" },
    { method: "POST", template: "/graphql", called: true },
    { method: "GET", template: "/graphql", called: true, query: ["operationName", "variables"] },
  ],
  graphql: [
    { type: "query", name: "Viewer", vars: ["first:Int"], root: ["viewer"], called: true },
    { type: "mutation", name: "StarMutation", vars: ["id:ID!"], root: ["addStar"], called: false },
    { type: "query", name: "RepoIssues", vars: ["owner:String!"], root: ["repository"], called: false },
    // sent in a POST body: operation names in bodies are not matched (value-free), so not determinable
    { type: "query", name: "Ping", vars: [], root: ["ping"], called: null },
  ],
  types: { Repository: ["stargazerCount", "viewerHasStarred"] },
};

module.exports = {
  hosts: ["app.jsclient.test"], TRUTH, BUNDLE,
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/") return html(res, '<!doctype html><html><head><title>JS client bench</title><script src="/static/main.7c1e9a.js"></script></head><body><p>JS client bench</p></body></html>');
    if (p === "/static/main.7c1e9a.js") return js(res, BUNDLE());
    if (p === "/static/logo.svg") return send(res, 200, "image/svg+xml", '<svg xmlns="http://www.w3.org/2000/svg"/>');
    if (p === "/graphql") return json(res, { data: { viewer: { login: "bench" } } });
    if (p.startsWith("/api/")) return json(res, { ok: true });
    return send(res, 404, "text/plain", "nf");
  },
};
