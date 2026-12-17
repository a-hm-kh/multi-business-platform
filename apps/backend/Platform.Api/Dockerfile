FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json Directory.Build.props ./
COPY apps/backend/Platform.Api/Platform.Api.csproj apps/backend/Platform.Api/
RUN dotnet restore apps/backend/Platform.Api/Platform.Api.csproj
COPY apps/backend/Platform.Api/ apps/backend/Platform.Api/
RUN dotnet publish apps/backend/Platform.Api/Platform.Api.csproj -c Release --no-restore -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app/publish .
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "Platform.Api.dll"]
