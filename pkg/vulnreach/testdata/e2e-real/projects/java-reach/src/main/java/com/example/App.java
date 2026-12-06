package com.example;

import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPException;
import io.vertx.core.Vertx;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.handler.StaticHandler;

public class App {
    static boolean login(String host, String dn, String password) {
        try (LDAPConnection c = new LDAPConnection(host, 389)) {
            c.bind(dn, password);
            return true;
        } catch (LDAPException e) {
            return false;
        }
    }

    public static void main(String[] args) {
        Vertx vertx = Vertx.vertx();
        Router router = Router.router(vertx);
        router.route("/static/*").handler(StaticHandler.create("webroot"));
        router.post("/login").handler(ctx -> ctx.response().end(String.valueOf(login("ldap", ctx.request().getParam("dn"), ctx.request().getParam("pw")))));
        vertx.createHttpServer().requestHandler(router).listen(8080);
    }
}
