using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using OidcProxy.Net.Endpoints;

namespace OidcProxy.Net.Tests.UnitTests.Endpoints;

public class ForwardedParametersTests
{
    private static readonly ForwardedParameters Keycloak = ForwardedParameters.Create(
        [KeyValuePair.Create("kc_action", new[] { "webauthn-register-passwordless" })],
        [KeyValuePair.Create("kc_action_status", new[] { "success", "cancelled", "error" })]);

    [Fact]
    public void A_login_without_configured_parameters_forwards_nothing()
    {
        Keycloak.TryReadAuthorizeParameters(Query("?rd=/x&ui_locales=de"), out var parameters, out var rejected)
            .Should().BeTrue();

        parameters.Should().BeEmpty();
        rejected.Should().BeNull();
    }

    [Fact]
    public void An_allowed_value_is_forwarded()
    {
        Keycloak.TryReadAuthorizeParameters(Query("?kc_action=webauthn-register-passwordless"), out var parameters, out _)
            .Should().BeTrue();

        parameters.Should().Equal(new Dictionary<string, string> { ["kc_action"] = "webauthn-register-passwordless" });
    }

    [Theory]
    [InlineData("?kc_action=")]
    [InlineData("?kc_action=update-password")]
    [InlineData("?kc_action=WEBAUTHN-REGISTER-PASSWORDLESS")]
    [InlineData("?kc_action=webauthn-register-passwordless%20")]
    [InlineData("?kc_action=webauthn-register-passwordless&kc_action=webauthn-register-passwordless")]
    public void Any_other_value_is_rejected(string queryString)
    {
        Keycloak.TryReadAuthorizeParameters(Query(queryString), out var parameters, out var rejected)
            .Should().BeFalse();

        parameters.Should().BeEmpty();
        rejected.Should().Be("kc_action");
    }

    [Fact]
    public void Without_configuration_nothing_is_forwarded_or_rejected()
    {
        ForwardedParameters.None.TryReadAuthorizeParameters(Query("?kc_action=anything"), out var parameters, out _)
            .Should().BeTrue();

        parameters.Should().BeEmpty();
    }

    [Theory]
    [InlineData("?code=c&kc_action_status=success", "success")]
    [InlineData("?code=c&kc_action_status=cancelled", "cancelled")]
    [InlineData("?code=c&kc_action_status=error", "error")]
    [InlineData("?code=c", null)]
    [InlineData("?code=c&kc_action_status=bogus", null)]
    [InlineData("?code=c&kc_action_status=success&kc_action_status=error", null)]
    public void Only_allowed_callback_values_are_passed_on(string queryString, string? expected)
    {
        var parameters = Keycloak.ReadCallbackParameters(Query(queryString));

        if (expected == null)
        {
            parameters.Should().BeEmpty();
        }
        else
        {
            parameters.Should().ContainSingle().Which.Should().Be(KeyValuePair.Create("kc_action_status", expected));
        }
    }

    [Theory]
    [InlineData("client_id")]
    [InlineData("redirect_uri")]
    [InlineData("REDIRECT_URI")]
    [InlineData("scope")]
    [InlineData("state")]
    [InlineData("nonce")]
    [InlineData("code_challenge")]
    [InlineData("request_uri")]
    [InlineData("response_type")]
    [InlineData("rd")]
    [InlineData("landingpage")]
    public void Protocol_and_proxy_parameters_cannot_be_forwarded(string name)
    {
        var create = () => ForwardedParameters.Create([KeyValuePair.Create(name, new[] { "x" })], null);

        create.Should().Throw<NotSupportedException>().WithMessage($"*\"{name}\"*");
    }

    [Theory]
    [InlineData("code")]
    [InlineData("state")]
    [InlineData("error")]
    [InlineData("iss")]
    public void Callback_parameters_the_proxy_owns_cannot_be_passed_on(string name)
    {
        var create = () => ForwardedParameters.Create(
            [KeyValuePair.Create("kc_action", new[] { "webauthn-register-passwordless" })],
            [KeyValuePair.Create(name, new[] { "x" })]);

        create.Should().Throw<NotSupportedException>();
    }

    [Fact]
    public void A_parameter_needs_at_least_one_allowed_value()
    {
        var create = () => ForwardedParameters.Create([KeyValuePair.Create("kc_action", new[] { " ", "" })], null);

        create.Should().Throw<NotSupportedException>().WithMessage("*at least one allowed value*");
    }

    [Fact]
    public void Callback_parameters_need_authorize_parameters()
    {
        var create = () => ForwardedParameters.Create(null,
            [KeyValuePair.Create("kc_action_status", new[] { "success" })]);

        create.Should().Throw<NotSupportedException>();
    }

    [Theory]
    [InlineData("/", "/?kc_action_status=success")]
    [InlineData("/x", "/x?kc_action_status=success")]
    [InlineData("/cases/42?tab=docs", "/cases/42?tab=docs&kc_action_status=success")]
    [InlineData("/cases/42?", "/cases/42?kc_action_status=success")]
    [InlineData("/cases/42?tab=docs#top", "/cases/42?tab=docs&kc_action_status=success#top")]
    [InlineData("/x?kc_action_status=cancelled&tab=docs", "/x?tab=docs&kc_action_status=success")]
    public void AppendToUrl_keeps_the_rest_of_the_url(string url, string expected)
    {
        ForwardedParameters.AppendToUrl(url, [KeyValuePair.Create("kc_action_status", "success")]).Should().Be(expected);
    }

    [Theory]
    [InlineData("/", true)]
    [InlineData("/cases/42?tab=docs", true)]
    [InlineData("/search?q=a%20b", true)]
    [InlineData("//evil.example", false)]
    [InlineData("/\\evil.example", false)]
    [InlineData("/%5cevil.example", false)]
    [InlineData("/%5Cevil.example", false)]
    [InlineData("/%2F/evil.example", false)]
    [InlineData("/%09/evil.example", false)]
    [InlineData("/\t/evil.example", false)]
    [InlineData("/x\r\nSet-Cookie:a=b", false)]
    [InlineData("https://evil.example/", false)]
    [InlineData("evil.example", false)]
    [InlineData("", false)]
    public void IsPathOnThisHost_rejects_anything_a_browser_could_send_elsewhere(string value, bool expected)
    {
        LoginEndpoint.IsPathOnThisHost(value).Should().Be(expected);
    }

    private static IQueryCollection Query(string queryString) => new QueryCollection(QueryHelpers.ParseQuery(queryString));
}
