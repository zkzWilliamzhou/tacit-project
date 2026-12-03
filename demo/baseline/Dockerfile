# syntax=docker/dockerfile:1.6
FROM node:20 AS build

WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci --ignore-scripts

COPY . .

RUN npm test
