FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY FrigoTrack/FrigoTrack.csproj FrigoTrack/
RUN dotnet restore FrigoTrack/FrigoTrack.csproj
COPY FrigoTrack/ FrigoTrack/
RUN dotnet publish FrigoTrack/FrigoTrack.csproj -c Release -o /app/publish

FROM mcr.microsoft.com/dotnet/runtime:8.0
WORKDIR /app
COPY --from=build /app/publish .
ENTRYPOINT ["dotnet", "FrigoTrack.dll"]
