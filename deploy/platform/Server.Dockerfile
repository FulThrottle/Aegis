FROM mcr.microsoft.com/dotnet/sdk:9.0@sha256:2f5eb32870b4c0074a3d5b5191a03553bcab7b74463a76a7c0a5f3ef65c90fe5 AS build
WORKDIR /src
COPY server/ ./server/
WORKDIR /src/server
RUN dotnet publish Aegis.Kms.Api/Aegis.Kms.Api.csproj -c Release -o /out/kms && dotnet publish Aegis.Admin.Web/Aegis.Admin.Web.csproj -c Release -o /out/admin
FROM mcr.microsoft.com/dotnet/aspnet:8.0@sha256:1601380775673021a23ea5985669f1daf03719faaa684f839da1752fb48cfc7f AS base
WORKDIR /app
RUN mkdir -p /state && chown app:app /state
USER app
FROM base AS kms
COPY --from=build /out/kms/ ./
ENTRYPOINT ["dotnet", "Aegis.Kms.Api.dll"]
FROM base AS admin
COPY --from=build /out/admin/ ./
ENTRYPOINT ["dotnet", "Aegis.Admin.Web.dll"]
